// Copyright 2026 KSLengYu
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

#pragma once
#include <mach/mach_types.h>
#include <stdint.h>
#include <stddef.h>

enum KernelVersion {
    BigSur = 20,
    Tahoe = 25,
};

class KernelPatcher {
public:
    struct RouteRequest {
        const char *symbol;
        size_t size;
        mach_vm_address_t to;
        mach_vm_address_t *org;
        RouteRequest(const char *s, mach_vm_address_t t, mach_vm_address_t *o)
            : symbol(s), size(0), to(t), org(o) {}
    };

    bool routeMultipleLong(size_t id, RouteRequest *reqs, size_t num,
                           mach_vm_address_t start = 0, size_t size = 0,
                           bool kernelRoute = true, bool force = false);
};

class LiluAPI {
public:
    enum class Error { NoError = 0 };
    static constexpr size_t CompatibilityVersion = 120;

    Error requestAccess(size_t version = CompatibilityVersion, bool check = false);
    Error releaseAccess();
    Error shouldLoad(const char *product, size_t version, uint32_t runmode,
                     const char **disableArg, size_t disableArgNum,
                     const char **debugArg, size_t debugArgNum,
                     const char **betaArg, size_t betaArgNum,
                     KernelVersion min, KernelVersion max, bool &printDebug);
    Error onPatcherLoad(void (*cb)(void *user, KernelPatcher &patcher), void *user = nullptr);
};

extern LiluAPI lilu;
extern "C" void lilu_os_log(const char *format, ...) __attribute__((format(printf, 1, 2)));
