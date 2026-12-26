/* Custom 4.19.152-perf+ — Android arm64 kernel
 * Extracted from kernel.elf by CVE-2026-43499 exploit adapter
 * KIMAGE_TEXT_BASE=0xffffff8008000000, _text=0xffffff8008080000
 * All offsets are relative to KIMAGE_TEXT_BASE
 * Missing symbols (=0) are resolved via kallsyms_lookup_name at runtime */
#define STRUCT_OFFSETS_4_19 \
  .task_prio=0xB4, .task_normal_prio=0xBC, .task_sched_task_group=0x3C0, \
  .task_pi_lock=0x8BC, .task_pi_waiters=0x8C8, \
  .task_pi_top_task=0x8D8, .task_pi_blocked_on=0x8E0, \
  .task_pid=0x630, .task_tgid=0x634, .task_real_parent=0x640, \
  .task_atomic_flags=0x5F8, .task_real_cred=0x7D8, .task_cred=0x7E0, \
  .task_comm=0x7E8, .task_tasks=0x4D8, .task_seccomp=0x898, \
  .mm_owner=0x330, .waiter_compact=1

OFFSETS_ENTRY("4.19.152-perf+",
  .kernel_phys_load=0x80000000ULL,
  .kimage_text_base=0xffffff8008000000ULL,
  STRUCT_OFFSETS_4_19,
  .off_init_task=0x240C000,
  .off_init_cred=0x241C020,
  .off_init_uts_ns=0x240BC28,
  .off_empty_zero_page=0x2734000,
  .off_root_task_group=0x273ADC0,
  .off_selinux_enforcing=0x28C7001,  /* selinux_state.enforcing */
  .off_kptr_restrict=0x240B750,
  .off_sig_enforce=0x242A460,  /* sig_enforce */
  .off_kallsyms_lookup_name=0x1A1EC0,  /* kallsyms_lookup_name (image offset) */
  .off_selinux_blob_sizes=0,
  .off_security_hook_heads=0x20488F8,
  .off_kmalloc_caches=0x20483F8,
  .off_anon_pipe_buf_ops=0x18631C0,
  .off_ashmem_misc_fops=0,  /* UMH path disabled */
  .off_ashmem_fops=0x1A9E3B0,
  .off_ashmem_ioctl=0xCBBDF0,
  .off_ashmem_compat_ioctl=0xCBC728,
  .off_ashmem_mmap=0xCBC780,
  .off_ashmem_open=0xCBC900,
  .off_ashmem_release=0xCBC980,
  .off_ashmem_show_fdinfo=0xCBCAA0,
  .off_configfs_read_iter=0,
  .off_configfs_bin_write_iter=0,
  .off_copy_splice_read=0x314788,  /* generic_file_splice_read */
  .off_noop_llseek=0x2CF980,
  .off_cap_capable_active=0,
  .off_slide_nfulnl_logger=0,
  .off_slide_loggers_0_1=0,
  .off_slide_boot_id=0,
  .off_system_unbound_wq=0,
  .off_call_usermodehelper_exec_work=0,
),
