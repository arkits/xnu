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
