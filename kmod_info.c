// Copyright 2026 KSLengYu
// SPDX-License-Identifier: Apache-2.0
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

#include <mach/mach_types.h>

extern kern_return_t _start(kmod_info_t *ki, void *data);
extern kern_return_t _stop(kmod_info_t *ki, void *data);
extern kern_return_t BtRpaFix_kern_start(kmod_info_t *ki, void *data);
extern kern_return_t BtRpaFix_kern_stop(kmod_info_t *ki, void *data);

#define BTRPA_KMOD_DECL(id, ver, start, stop) KMOD_EXPLICIT_DECL(id, ver, start, stop)
__attribute__((visibility("default"))) BTRPA_KMOD_DECL(KEXT_ID, KEXT_VERSION, _start, _stop)
__private_extern__ kmod_start_func_t *_realmain = BtRpaFix_kern_start;
__private_extern__ kmod_stop_func_t *_antimain = BtRpaFix_kern_stop;
__private_extern__ int _kext_apple_cc = __APPLE_CC__;
