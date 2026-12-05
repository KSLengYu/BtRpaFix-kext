// Copyright 2026 KSLengYu
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

#include "lilu_min.hpp"
#include "trampoline_blob.h"

#include <IOKit/IOLib.h>
#include <IOKit/IOService.h>
#include <libkern/OSAtomic.h>
#include <pexpert/pexpert.h>
#include <sys/sysctl.h>
#include <sys/vnode.h>
#include <string.h>
#include <stdint.h>

struct ipc_port;
struct vnode;

namespace {

constexpr size_t kPageSize = 4096;
constexpr uint32_t kMhMagic64 = 0xFEEDFACF;      // MH_MAGIC_64
constexpr uint32_t kCpuTypeX86_64 = 0x01000007;  // CPU_TYPE_X86_64
constexpr uint32_t kLcSegment64 = 0x19;          // LC_SEGMENT_64
constexpr uint32_t kMaxPatchLen = 16;
constexpr uint32_t kDataReserveBytes = 0x190;    // 384B table + 4B cursor + 12B align/pad

const char kTargetPath[] = "/usr/sbin/bluetoothd";

// Verified unique masked x86_64 byte signatures across macOS bluetoothd builds (tested on 25G83 & 25G342)
const uint8_t kSigHook1[25] = {
    0x85, 0xc0, 0x75, 0x15, 0x80, 0x7d, 0xd7, 0x00, 0x74, 0x0f,
    0x8b, 0x45, 0xb8, 0x8b, 0x4d, 0xbb, 0x41, 0x89, 0x4c, 0x24, 0x03, 0x41, 0x89, 0x04, 0x24
};
const uint8_t kMaskHook1[25] = {
    1,1,1,1,1,1,1,1,1,1,
    1,1,1,1,1,1,1,1,1,1,1,1,1,1,1
};

const uint8_t kSigHook2[23] = {
    0x41, 0x0f, 0xb6, 0x17, 0x49, 0x8d, 0x4f, 0x01,
    0x48, 0x8d, 0x35, 0,0,0,0,
    0xbf, 0xb1, 0x00, 0x00, 0x00, 0x31, 0xc0, 0xe8
};
const uint8_t kMaskHook2[23] = {
    1,1,1,1,1,1,1,1,
    1,1,1,0,0,0,0,
    1,1,1,1,1,1,1,1
};

const uint8_t kSigHook3[23] = {
    0x41, 0x0f, 0xb6, 0x17, 0x49, 0x8d, 0x4f, 0x01,
    0x48, 0x8d, 0x35, 0,0,0,0,
    0xbf, 0xb2, 0x00, 0x00, 0x00, 0x31, 0xc0, 0xe8
};
const uint8_t kMaskHook3[23] = {
    1,1,1,1,1,1,1,1,
    1,1,1,0,0,0,0,
    1,1,1,1,1,1,1,1
};

const uint8_t kSigHook4[24] = {
    0x48, 0x8d, 0x35, 0,0,0,0,
    0x45, 0x31, 0xf6,
    0xbf, 0xb0, 0x00, 0x00, 0x00,
    0x31, 0xc0, 0xe8, 0,0,0,0, 0x85, 0xc0
};
const uint8_t kMaskHook4[24] = {
    1,1,1,0,0,0,0,
    1,1,1,
    1,1,1,1,1,
    1,1,1,0,0,0,0, 1,1
};

const uint8_t kSigPhyWait[23] = {
    0x8b, 0x4d, 0xb8, 0x89, 0xc8, 0x8a, 0x55, 0xbf, 0x08, 0xd0, 0xa8, 0x01,
    0x74, 0,
    0x89, 0xc8, 0x34, 0x01, 0x20, 0xd0, 0x3c, 0x01, 0x75
};
const uint8_t kMaskPhyWait[23] = {
    1,1,1,1,1,1,1,1,1,1,1,1,
    1,0,
    1,1,1,1,1,1,1,1,1
};

struct SiteSpec {
    const char *label;
    const uint8_t *sig;
    const uint8_t *mask;
    size_t sigLen;
    uint32_t patchDelta;
    uint32_t patchLen;
    uint32_t caveEntryOff;
    bool isPhyBytePatch;
};

static const SiteSpec kSites[5] = {
    { "hook1_save_rpa",  kSigHook1,    kMaskHook1,   sizeof(kSigHook1),   10, 15, kOff_hook1_save_rpa, false },
    { "hook2_add_fal",   kSigHook2,    kMaskHook2,   sizeof(kSigHook2),    0,  8, kOff_hook2_add_fal,  false },
    { "hook3_rem_fal",   kSigHook3,    kMaskHook3,   sizeof(kSigHook3),    0,  8, kOff_hook3_rem_fal,  false },
    { "hook4_clr_fal",   kSigHook4,    kMaskHook4,   sizeof(kSigHook4),   10,  5, kOff_hook4_clr_fal,  false },
    { "phy_wait_bypass", kSigPhyWait,  kMaskPhyWait, sizeof(kSigPhyWait), 12,  1, 0,                   true  },
};

using CsValidatePageFn = void (*)(vnode *, ipc_port *, uint64_t, const void *, int *, int *, int *);
mach_vm_address_t gOrigCsValidate = 0;

volatile uint32_t gRoutedOk = 0;
volatile uint32_t gHitsH1 = 0;
volatile uint32_t gHitsH2 = 0;
volatile uint32_t gHitsH3 = 0;
volatile uint32_t gHitsH4 = 0;
volatile uint32_t gHitsCave = 0;
volatile uint32_t gHitsPhyWait = 0;

volatile uint32_t *const kSiteCounters[5] = {
    &gHitsH1, &gHitsH2, &gHitsH3, &gHitsH4, &gHitsPhyWait
};

bool gDisabled = false;
bool gDebugEnabled = false;
bool gStartedOk = false;

// Runtime-discovered Mach-O layout & relocated cave/site state
vnode *gBluetoothdVnode = nullptr;
bool gLayoutSpin = false;
bool gLayoutReady = false;
uint64_t gHeaderPageOff = 0;
uint64_t gTextVmAddr = 0;
uint64_t gTextCodeStart = 0;
uint64_t gTextCodeEnd = 0;
uint64_t gCaveVA = 0;
uint64_t gCavePageRelOff = 0;
uint32_t gCaveInPage = 0;
uint8_t gCaveBlob[sizeof(kCaveTemplate)] = {};

uint32_t gSiteState[5] = {};
uint64_t gSiteRelOff[5] = { UINT64_MAX, UINT64_MAX, UINT64_MAX, UINT64_MAX, UINT64_MAX };
uint8_t gSiteOrig[5][kMaxPatchLen] = {};
uint8_t gSitePatch[5][kMaxPatchLen] = {};

char gSysctlBuf[128] = "v=0.2.0 rt=0 lay=0 h1=0 h2=0 h3=0 h4=0 cave=0 phy=0";

int sysctlHandler(struct sysctl_oid *oidp, void *arg1, int arg2, struct sysctl_req *req) {
    char buf[128];
    uint32_t rt = __atomic_load_n(&gRoutedOk, __ATOMIC_ACQUIRE);
    uint32_t lay = __atomic_load_n(&gLayoutReady, __ATOMIC_ACQUIRE) ? 1U : 0U;
    snprintf(buf, sizeof(buf), "v=0.2.0 rt=%u lay=%u h1=%u h2=%u h3=%u h4=%u cave=%u phy=%u",
             rt, lay, gHitsH1, gHitsH2, gHitsH3, gHitsH4, gHitsCave, gHitsPhyWait);
    return sysctl_handle_string(oidp, buf, sizeof(buf), req);
}

SYSCTL_PROC(_debug, OID_AUTO, btrpafix, CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_NOAUTO,
            gSysctlBuf, sizeof(gSysctlBuf), sysctlHandler, "A", "BtRpaFix status");

inline uint32_t readU32LE(const uint8_t *p) {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

inline uint64_t readU64LE(const uint8_t *p) {
    return static_cast<uint64_t>(readU32LE(p)) |
           (static_cast<uint64_t>(readU32LE(p + 4)) << 32);
}

inline void writeI32LE(uint8_t *p, int32_t v) {
    uint32_t u = static_cast<uint32_t>(v);
    p[0] = static_cast<uint8_t>(u & 0xffU);
    p[1] = static_cast<uint8_t>((u >> 8) & 0xffU);
    p[2] = static_cast<uint8_t>((u >> 16) & 0xffU);
    p[3] = static_cast<uint8_t>((u >> 24) & 0xffU);
}

bool eqFixedName(const uint8_t *field16, const char *name) {
    size_t nlen = strlen(name);
    if (nlen > 16) return false;
    for (size_t i = 0; i < nlen; i++) {
        if (field16[i] != static_cast<uint8_t>(name[i])) return false;
    }
    return nlen == 16 || field16[nlen] == 0;
}

bool isBluetoothd(vnode *vp) {
    if (!vp) return false;
    char path[MAXPATHLEN];
    int len = sizeof(path);
    if (vn_getpath(vp, path, &len) != 0) return false;
    return strcmp(path, kTargetPath) == 0;
}

void acquireLayoutLock() {
    while (__atomic_test_and_set(&gLayoutSpin, __ATOMIC_ACQUIRE)) {}
}

void releaseLayoutLock() {
    __atomic_clear(&gLayoutSpin, __ATOMIC_RELEASE);
}

void resetDiscoveryStateLocked() {
    __atomic_store_n(&gLayoutReady, false, __ATOMIC_RELEASE);
    gHeaderPageOff = 0;
    gTextVmAddr = 0;
    gTextCodeStart = 0;
    gTextCodeEnd = 0;
    gCaveVA = 0;
    gCavePageRelOff = 0;
    gCaveInPage = 0;
    for (size_t i = 0; i < 5; i++) {
        __atomic_store_n(&gSiteState[i], 0U, __ATOMIC_RELEASE);
        gSiteRelOff[i] = UINT64_MAX;
    }
}

bool parseMachOHeaderAndRelocate(const uint8_t *page, uint64_t pageOffset) {
    if (readU32LE(page) != kMhMagic64) return false;
    if (readU32LE(page + 4) != kCpuTypeX86_64) return false;

    uint32_t ncmds = readU32LE(page + 16);
    uint32_t sizeofcmds = readU32LE(page + 20);
    if (ncmds == 0 || ncmds > 512) return false;

    size_t cmdsLimit = 32 + static_cast<size_t>(sizeofcmds);
    if (cmdsLimit > kPageSize) cmdsLimit = kPageSize;

    bool foundText = false, foundTextCode = false, foundData = false;
    uint64_t textVmAddr = 0, textFileSize = 0, maxTextEndVA = 0;
    uint64_t textCodeStart = 0, textCodeEnd = 0;
    uint64_t dataVmAddr = 0, dataVmSize = 0, maxDataEndVA = 0;

    size_t pos = 32;
    for (uint32_t i = 0; i < ncmds && pos + 8 <= cmdsLimit; i++) {
        uint32_t cmd = readU32LE(page + pos);
        uint32_t cmdsize = readU32LE(page + pos + 4);
        if (cmdsize < 8 || pos + cmdsize > cmdsLimit) break;

        if (cmd == kLcSegment64 && cmdsize >= 72) {
            const uint8_t *seg = page + pos;
            const uint8_t *segname = seg + 8;
            uint64_t vmaddr = readU64LE(seg + 24);
            uint64_t vmsize = readU64LE(seg + 32);
            uint64_t fileoff = readU64LE(seg + 40);
            uint64_t filesize = readU64LE(seg + 48);
            uint32_t nsects = readU32LE(seg + 64);
            if (72 + static_cast<size_t>(nsects) * 80 > cmdsize) break;

            if (eqFixedName(segname, "__TEXT") && fileoff == 0) {
                foundText = true;
                textVmAddr = vmaddr;
                textFileSize = filesize;
                maxTextEndVA = vmaddr;
                for (uint32_t s = 0; s < nsects; s++) {
                    const uint8_t *sec = seg + 72 + s * 80;
                    uint64_t saddr = readU64LE(sec + 32);
                    uint64_t ssize = readU64LE(sec + 40);
                    uint32_t soff = readU32LE(sec + 48);
                    if (saddr + ssize > maxTextEndVA) maxTextEndVA = saddr + ssize;
                    if (eqFixedName(sec, "__text")) {
                        foundTextCode = true;
                        textCodeStart = soff;
                        textCodeEnd = soff + ssize;
                    }
                }
            } else if (eqFixedName(segname, "__DATA")) {
                foundData = true;
                dataVmAddr = vmaddr;
                dataVmSize = vmsize;
                maxDataEndVA = vmaddr;
                for (uint32_t s = 0; s < nsects; s++) {
                    const uint8_t *sec = seg + 72 + s * 80;
                    uint64_t saddr = readU64LE(sec + 32);
                    uint64_t ssize = readU64LE(sec + 40);
                    if (saddr + ssize > maxDataEndVA) maxDataEndVA = saddr + ssize;
                }
            }
        }
        pos += cmdsize;
        if (foundText && foundTextCode && foundData) break;
    }

    if (!foundText || !foundTextCode || !foundData) return false;

    const uint64_t caveAligned = (sizeof(kCaveTemplate) + 15ULL) & ~15ULL;
    uint64_t textEndVA = textVmAddr + textFileSize;
    if (textFileSize < kPageSize || textEndVA < maxTextEndVA + caveAligned) return false;

    uint64_t caveVA = textEndVA - caveAligned;
    uint64_t caveRelOff = caveVA - textVmAddr;
    uint64_t cavePageRelOff = caveRelOff & ~0xfffULL;
    uint32_t caveInPage = static_cast<uint32_t>(caveRelOff & 0xfffULL);
    if (caveInPage + sizeof(kCaveTemplate) > kPageSize) return false;

    uint64_t dataEndVA = dataVmAddr + dataVmSize;
    if (dataVmSize < kDataReserveBytes || dataEndVA < maxDataEndVA + kDataReserveBytes) return false;

    uint64_t tableVA = (dataEndVA - kDataReserveBytes) & ~15ULL;
    if (tableVA < maxDataEndVA || tableVA + kDataReserveBytes > dataEndVA) return false;
    uint64_t cursorVA = tableVA + 384ULL;

    memcpy(gCaveBlob, kCaveTemplate, sizeof(kCaveTemplate));
    for (size_t i = 0; i < kCaveRelocCount; i++) {
        const BtRpaCaveReloc &r = kCaveRelocs[i];
        if (static_cast<size_t>(r.off) + 4 > sizeof(gCaveBlob)) return false;
        uint64_t targetVA = (r.target == 0) ? tableVA : cursorVA;
        uint64_t nextIpVA = caveVA + r.off + 4ULL;
        int64_t disp64 = static_cast<int64_t>(targetVA) + static_cast<int64_t>(r.addend) - static_cast<int64_t>(nextIpVA);
        if (disp64 < INT32_MIN || disp64 > INT32_MAX) return false;
        writeI32LE(gCaveBlob + r.off, static_cast<int32_t>(disp64));
    }

    gHeaderPageOff = pageOffset;
    gTextVmAddr = textVmAddr;
    gTextCodeStart = textCodeStart;
    gTextCodeEnd = textCodeEnd;
    gCaveVA = caveVA;
    gCavePageRelOff = cavePageRelOff;
    gCaveInPage = caveInPage;
    __atomic_store_n(&gLayoutReady, true, __ATOMIC_RELEASE);

    lilu_os_log("BtRpaFix: layout hdr=0x%llx cave=0x%llx data=0x%llx\n",
                pageOffset, caveVA, tableVA);
    return true;
}

int findMaskedPattern(const uint8_t *page, const uint8_t *sig, const uint8_t *mask, size_t sigLen) {
    if (sigLen > kPageSize) return -1;
    const size_t limit = kPageSize - sigLen;
    const uint8_t b0 = sig[0];
    for (size_t i = 0; i <= limit; i++) {
        if (page[i] != b0) continue;
        bool ok = true;
        for (size_t k = 1; k < sigLen; k++) {
            if (mask[k] && page[i + k] != sig[k]) {
                ok = false;
                break;
            }
        }
        if (ok) return static_cast<int>(i);
    }
    return -1;
}

void installOrRefreshSite(uint8_t *page, uint64_t relOff, size_t idx) {
    const SiteSpec &spec = kSites[idx];
    uint32_t st = __atomic_load_n(&gSiteState[idx], __ATOMIC_ACQUIRE);

    if (st == 2) {
        uint64_t siteRelOff = gSiteRelOff[idx];
        if ((siteRelOff & ~0xfffULL) != relOff) return;
        uint32_t inPage = static_cast<uint32_t>(siteRelOff & 0xfffULL);
        uint8_t *slot = page + inPage;
        if (memcmp(slot, gSitePatch[idx], spec.patchLen) == 0) return;
        if (memcmp(slot, gSiteOrig[idx], spec.patchLen) != 0) return;
        memmove(slot, gSitePatch[idx], spec.patchLen);
        OSIncrementAtomic(reinterpret_cast<volatile SInt32 *>(kSiteCounters[idx]));
        return;
    }

    if (st != 0) return;

    int match = findMaskedPattern(page, spec.sig, spec.mask, spec.sigLen);
    if (match < 0) return;

    uint32_t inPage = static_cast<uint32_t>(match) + spec.patchDelta;
    if (inPage + spec.patchLen > kPageSize) return;

    uint32_t expected = 0;
    if (!__atomic_compare_exchange_n(&gSiteState[idx], &expected, 1U, false,
                                      __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        return;
    }

    uint8_t *slot = page + inPage;
    if (spec.isPhyBytePatch) {
        if (slot[0] != 0x74) {
            __atomic_store_n(&gSiteState[idx], 0U, __ATOMIC_RELEASE);
            return;
        }
        gSiteOrig[idx][0] = 0x74;
        gSitePatch[idx][0] = 0xeb;
    } else {
        if (spec.patchLen < 5 || spec.patchLen > kMaxPatchLen) {
            __atomic_store_n(&gSiteState[idx], 0U, __ATOMIC_RELEASE);
            return;
        }
        uint64_t siteVA = gTextVmAddr + relOff + inPage;
        uint64_t targetVA = gCaveVA + spec.caveEntryOff;
        int64_t rel32_64 = static_cast<int64_t>(targetVA) - static_cast<int64_t>(siteVA + 5ULL);
        if (rel32_64 < INT32_MIN || rel32_64 > INT32_MAX) {
            __atomic_store_n(&gSiteState[idx], 0U, __ATOMIC_RELEASE);
            return;
        }
        memcpy(gSiteOrig[idx], slot, spec.patchLen);
        gSitePatch[idx][0] = 0xe8;
        writeI32LE(gSitePatch[idx] + 1, static_cast<int32_t>(rel32_64));
        for (uint32_t k = 5; k < spec.patchLen; k++) gSitePatch[idx][k] = 0x90;
    }

    gSiteRelOff[idx] = relOff + inPage;
    memmove(slot, gSitePatch[idx], spec.patchLen);
    __atomic_store_n(&gSiteState[idx], 2U, __ATOMIC_RELEASE);

    if (OSIncrementAtomic(reinterpret_cast<volatile SInt32 *>(kSiteCounters[idx])) == 0) {
        lilu_os_log("BtRpaFix: applied %s @ 0x%llx\n", spec.label, relOff + inPage);
    }
}

void patchedCsValidatePage(vnode *vp, ipc_port *pager, uint64_t pageOffset,
                           const void *data, int *validated_p, int *tainted_p, int *nx_p) {
    reinterpret_cast<CsValidatePageFn>(gOrigCsValidate)(vp, pager, pageOffset, data, validated_p, tainted_p, nx_p);

    if (gDisabled || !data || !vp) return;

    uint8_t *page = const_cast<uint8_t *>(static_cast<const uint8_t *>(data));
    vnode *cur = __atomic_load_n(&gBluetoothdVnode, __ATOMIC_ACQUIRE);

    if (readU32LE(page) == kMhMagic64 && readU32LE(page + 4) == kCpuTypeX86_64) {
        if (!isBluetoothd(vp)) {
            if (vp == cur) {
                acquireLayoutLock();
                if (gBluetoothdVnode == vp) {
                    __atomic_store_n(&gBluetoothdVnode, static_cast<vnode *>(nullptr), __ATOMIC_RELEASE);
                    resetDiscoveryStateLocked();
                }
                releaseLayoutLock();
            }
            return;
        }

        acquireLayoutLock();
        if (gBluetoothdVnode != vp) {
            resetDiscoveryStateLocked();
            __atomic_store_n(&gBluetoothdVnode, vp, __ATOMIC_RELEASE);
        }
        if (!__atomic_load_n(&gLayoutReady, __ATOMIC_ACQUIRE)) {
            parseMachOHeaderAndRelocate(page, pageOffset);
        }
        releaseLayoutLock();
        return;
    }

    if (vp != cur) return;

    if (!__atomic_load_n(&gLayoutReady, __ATOMIC_ACQUIRE)) return;

    if (pageOffset == gHeaderPageOff && !isBluetoothd(vp)) {
        acquireLayoutLock();
        if (gBluetoothdVnode == vp) {
            __atomic_store_n(&gBluetoothdVnode, static_cast<vnode *>(nullptr), __ATOMIC_RELEASE);
            resetDiscoveryStateLocked();
        }
        releaseLayoutLock();
        return;
    }

    if (pageOffset < gHeaderPageOff) return;
    uint64_t relOff = pageOffset - gHeaderPageOff;

    if (relOff == gCavePageRelOff) {
        if (memcmp(page + gCaveInPage, gCaveBlob, sizeof(gCaveBlob)) == 0) return;
        for (size_t i = 0; i < sizeof(gCaveBlob); i++) {
            if (page[gCaveInPage + i] != 0) return;
        }
        memmove(page + gCaveInPage, gCaveBlob, sizeof(gCaveBlob));
        if (OSIncrementAtomic(reinterpret_cast<volatile SInt32 *>(&gHitsCave)) == 0) {
            lilu_os_log("BtRpaFix: installed cave blob (%u bytes @ 0x%llx)\n",
                        static_cast<unsigned>(sizeof(gCaveBlob)), gCaveVA);
        }
        return;
    }

    uint64_t codeStartPage = gTextCodeStart & ~0xfffULL;
    if (relOff >= codeStartPage && relOff < gTextCodeEnd) {
        for (size_t i = 0; i < 5; i++) {
            installOrRefreshSite(page, relOff, i);
        }
    }
}

void onPatcherLoadCb(void *, KernelPatcher &patcher) {
    KernelPatcher::RouteRequest req(
        "_cs_validate_page",
        reinterpret_cast<mach_vm_address_t>(patchedCsValidatePage),
        &gOrigCsValidate);
    if (!patcher.routeMultipleLong(0, &req, 1, 0, 0, true, false)) {
        lilu_os_log("BtRpaFix: failed to route _cs_validate_page\n");
    } else {
        __atomic_store_n(&gRoutedOk, 1U, __ATOMIC_RELEASE);
    }
}

} // namespace

class BtRpaFix : public IOService {
    OSDeclareDefaultStructors(BtRpaFix)
public:
    bool start(IOService *provider) override {
        return IOService::start(provider) && gStartedOk;
    }
};

OSDefineMetaClassAndStructors(BtRpaFix, IOService)

extern "C" kern_return_t BtRpaFix_kern_start(kmod_info_t *, void *) {
    char arg[64] = {};
    if (PE_parse_boot_argn("-btrpafixoff", arg, sizeof(arg))) {
        gDisabled = true;
        lilu_os_log("BtRpaFix: disabled by -btrpafixoff\n");
        return KERN_SUCCESS;
    }

    sysctl_register_oid(&sysctl__debug_btrpafix);

    if (lilu.requestAccess() != LiluAPI::Error::NoError) {
        lilu_os_log("BtRpaFix: requestAccess failed\n");
        return KERN_SUCCESS;
    }

    const char *disableArgs[] = { "-btrpafixoff" };
    const char *debugArgs[]   = { "-btrpafixdbg" };
    const char *betaArgs[]    = { "-btrpafixbeta" };
    if (lilu.shouldLoad("BtRpaFix", 2, 1 /*AllowNormal*/,
                        disableArgs, 1, debugArgs, 1, betaArgs, 1,
                        KernelVersion::BigSur, KernelVersion::Tahoe,
                        gDebugEnabled) == LiluAPI::Error::NoError) {
        gStartedOk = true;
        lilu.onPatcherLoad(onPatcherLoadCb, nullptr);
    }

    lilu.releaseAccess();
    return KERN_SUCCESS;
}

extern "C" kern_return_t BtRpaFix_kern_stop(kmod_info_t *, void *) {
    return KERN_FAILURE;
}
