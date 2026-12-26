/*
 * SPDX-License-Identifier: GPL-2.0-only
 *
 * Copyright (C) 2026 某亚瑟
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms of the GNU General Public License version 2 as published
 * by the Free Software Foundation.
 *
 * This program is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License along
 * with this program; if not, see <https://www.gnu.org/licenses/>.
 *
 * Upstream: Repobor/ghostlock-cve-2026-43499-4.19-thyme (GPL-2.0), which
 * derives from ccp-p/...-k40 and IonStack/CVE-2026-43499 (Apache-2.0).
 * See NOTICE for the full component inventory.
 */

/*
 * modpost replacement for our out-of-tree KernelSU build.
 *
 * kbuild normally generates <module>.mod.c with this_module + __versions, and
 * modpost writes the vermagic/name/depends modinfo entries.  We compile the
 * SukiSU sources directly with clang (no kbuild, no full kernel tree), so this
 * file supplies the same pieces by hand:
 *
 *   - struct module __this_module in .gnu.linkonce.this_module, with .init and
 *     .exit pointing at the aliases that module_init/module_exit created in
 *     core/init.c;
 *   - .modinfo: vermagic must match the device verbatim, name= and depends=
 *     are what the loader keys on;
 *   - __versions: deliberately a 1-byte section.  4.19's check_version()
 *     treats "section exists, zero entries" as "no version info, warn and
 *     continue"; a missing section instead goes through try_to_force_load(),
 *     which is compiled out (CONFIG_MODULE_FORCE_LOAD=n) and fails -ENOEXEC.
 *     A module shipped prebuilt for this kernel does the same;
 *   - .plt/.init.plt: module_frob_arch_sections() hard-requires both when
 *     CONFIG_ARM64_MODULE_PLTS=y, before it lays the module out.
 *
 * Compiled with the same flags as the rest of the module.
 */
#include <linux/stddef.h>
#include <linux/module.h>
#include <linux/init.h>

/* created by module_init()/module_exit() in core/init.c */
extern int init_module(void);
extern void cleanup_module(void);

/*
 * This device's 4.19.152-perf+ kernel has one extra 8-byte field in struct
 * module before `param_lock`, so `mod->init` lives at 0x178, not the 0x170
 * that kheaders.tar.xz's module.h produces.  core_layout is cacheline aligned
 * to 0x180, which absorbs the difference: name is still at 0x18, and
 * core_layout / init_layout / exit stay at 0x180 / 0x1d0 / 0x310.
 *
 * With the headers' layout the kernel read offset 0x178 as NULL and skipped
 * kernelsu_init() completely (load_module still returned 0), so no hook and
 * no domain setup ever ran.  Place the fields at the offsets the running
 * kernel actually reads, keeping the 0x340-byte section size it expects.
 */
struct k419_this_module {
    char pad_before_name[0x18];
    char name[MODULE_NAME_LEN];
    char pad_after_name[0x178 - 0x18 - MODULE_NAME_LEN];
    int (*init)(void);
    char pad_after_init[0x310 - 0x180];
    void (*exit)(void);
    char pad_tail[0x340 - 0x318];
};

char __check_name_offset[(offsetof(struct k419_this_module, name) == 0x18) ? 1 : -1];
char __check_init_offset[(offsetof(struct k419_this_module, init) == 0x178) ? 1 : -1];
char __check_exit_offset[(offsetof(struct k419_this_module, exit) == 0x310) ? 1 : -1];
char __check_size[(sizeof(struct k419_this_module) == 0x340) ? 1 : -1];

struct k419_this_module __k419_this_module
__attribute__((section(".gnu.linkonce.this_module"), used, aligned(64))) = {
	.name = "kernelsu_k419",
	.init = init_module,
	.exit = cleanup_module,
};

/* Keep the conventional symbol name for THIS_MODULE users; the kernel loader
 * locates the section itself, not the symbol. */
extern struct module __this_module __attribute__((alias("__k419_this_module")));

static const char __attribute__((section(".modinfo"), used, aligned(1)))
modinfo_vermagic[] =
	"vermagic=4.19.152-perf+ SMP preempt mod_unload modversions aarch64";
static const char __attribute__((section(".modinfo"), used, aligned(1)))
modinfo_name[] = "name=kernelsu_k419";
static const char __attribute__((section(".modinfo"), used, aligned(1)))
modinfo_depends[] = "depends=";

/* zero entries: check_version() warns "no symbol version" and passes */
__asm__(
	".section __versions,\"a\"\n"
	".byte 0\n"
	".previous\n"
	".section .plt,\"ax\"\n"
	".byte 0\n"
	".previous\n"
	".section .init.plt,\"ax\"\n"
	".byte 0\n"
	".previous\n"
);
