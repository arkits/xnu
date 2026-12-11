/*
 * Raspberry Pi stand-ins for the HakiOS loader-log hooks.
 *
 * The HakiOS changes ported into this tree (AMFI/Sandbox stand-ins, exec and
 * trace diagnostics) write bring-up notes to their UEFI loader's log. The Pi
 * has no such log: everything goes to the kernel's own console instead.
 */
#include <kern/task.h>
#include <kern/thread.h>
#include <kern/misc_protos.h>
#include <stdarg.h>
extern int vsnprintf(char *, size_t, const char *, va_list);

void loader_log_line(const char *line);
void loader_log_putc(char c);
void hakios_tl(const char *format, ...) __printflike(1, 2);
uint32_t hakios_task_slide(void);
void hk_crash_report(const char *name, int pid, int sig);
void loader_return(void);

/* The system never sleeps on the Pi: IOPMrootDomain reads this as "not ready". */
bool hakios_cpus_ready = false;

void
loader_log_line(const char *line)
{
	printf("%s", line);
}

void
loader_log_putc(char c)
{
	printf("%c", c);
}

void
hakios_tl(const char *format, ...)
{
	va_list ap;
	char buf[256];
	va_start(ap, format);
	vsnprintf(buf, sizeof(buf), format, ap);
	va_end(ap);
	printf("%s", buf);
}

uint32_t
hakios_task_slide(void)
{
	return (uint32_t)current_task()->task_shared_region_slide;
}

void
hk_crash_report(const char *name, int pid, int sig)
{
	printf("crash: %s[%d] signal %d\n", name, pid, sig);
}

void
loader_return(void)
{
}

/*
 * Board hooks the HakiOS IOKit stand-ins (MiniIOMobileFramebuffer, MiniIOSurface,
 * MiniIOHIDResource) call. The Pi has no display pipe to flip, no slow cores, no
 * GPU and no software backlight: each says so.
 */
struct hakios_board;
const struct hakios_board *hakios_board(void);
uint64_t hakios_gpu_trim_all(void);
unsigned hakios_slow_cores(void);
int hakios_bind_slow_core(unsigned n);
void loader_screen_shown(uint64_t phys);
void loader_screen_shown_frame(uint64_t phys, uint32_t width, uint32_t height, uint32_t stride);
void hakios_mmio_watch(const char *name, uint32_t phys);
void hakios_cpufreq_hint(void);
bool hakios_display_scan_start(void);
bool hakios_display_scan(uint32_t *frame, uint32_t *line);
bool hakios_display_scan_video(void);
bool hakios_backlight_soft(void);
uint32_t hakios_backlight_dim(void);
void hakios_backlight_set_redraw(void (*redraw)(void));
void hakios_hid_post(uint32_t type, uint32_t device, uint64_t time, const void *data, uint32_t length);

uint64_t loader_recording[3];

const struct hakios_board *hakios_board(void) { return NULL; }
uint64_t hakios_gpu_trim_all(void) { return 0; }
unsigned hakios_slow_cores(void) { return 0; }
int hakios_bind_slow_core(__unused unsigned n) { return -1; }
void loader_screen_shown(__unused uint64_t phys) { }
void loader_screen_shown_frame(__unused uint64_t phys, __unused uint32_t width, __unused uint32_t height, __unused uint32_t stride) { }
void hakios_mmio_watch(__unused const char *name, __unused uint32_t phys) { }
void hakios_cpufreq_hint(void) { }
bool hakios_display_scan_start(void) { return false; }
bool hakios_display_scan(__unused uint32_t *frame, __unused uint32_t *line) { return false; }
bool hakios_display_scan_video(void) { return false; }
bool hakios_backlight_soft(void) { return false; }
uint32_t hakios_backlight_dim(void) { return 256; }
void hakios_backlight_set_redraw(__unused void (*redraw)(void)) { }
void hakios_hid_post(__unused uint32_t type, __unused uint32_t device, __unused uint64_t time, __unused const void *data, __unused uint32_t length) { }
