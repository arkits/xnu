/*
 * tvpi_keys.c -- /dev/tvpi-keys: the serial console's keystrokes, for the tvOS window server.
 *
 * QEMU's raspi4b has no USB keyboard and no Bluetooth remote, but its serial port does take input. While a program
 * holds /dev/tvpi-keys open, every byte typed on the serial console goes there instead of to /dev/console's tty
 * (which nothing in tvOS reads). libtvpi, running inside backboardd, reads the bytes and turns them into HID
 * keyboard events: arrows move the focus, Return selects, Escape is Menu (userland/libtvpi in the rpi-xnu project).
 *
 *   open():  one reader at a time (EBUSY otherwise); anyone may open it (mode 0666: backboardd runs as mobile)
 *   read():  blocks until at least one byte is there (O_NONBLOCK: EWOULDBLOCK), returns as many as fit
 *   close(): keystrokes go back to the console's tty
 */
#include <pexpert/arm64/board_config.h>

#if defined(ARM64_BOARD_CONFIG_BCM2711)

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/conf.h>
#include <sys/errno.h>
#include <sys/proc.h>
#include <sys/uio.h>
#include <sys/filio.h>
#include <sys/vnode.h>
#include <sys/fcntl.h>
#include <kern/locks.h>
#include <miscfs/devfs/devfs.h>

#define TK_RING         512u    /* bytes kept while the reader is slow; more than that are dropped */

static LCK_GRP_DECLARE(tk_lck_grp, "tvpi_keys");
static LCK_MTX_DECLARE(tk_lock, &tk_lck_grp);
static uint8_t tk_ring[TK_RING];
static uint32_t tk_head, tk_tail;       /* bytes are taken at head, put at tail; equal: empty */
static bool tk_open;
static uint32_t tk_dropped;

/* From the serial console's input thread (cons_cinput): true if the byte was taken here. */
bool tvpi_keys_take(char ch);
bool
tvpi_keys_take(char ch)
{
	bool taken = false;

	lck_mtx_lock(&tk_lock);
	if (tk_open) {
		uint32_t next = (tk_tail + 1) % TK_RING;

		if (next != tk_head) {
			tk_ring[tk_tail] = (uint8_t)ch;
			tk_tail = next;
			wakeup(tk_ring);
		} else {
			tk_dropped++;
		}
		taken = true;
	}
	lck_mtx_unlock(&tk_lock);
	return taken;
}

static int
tk_dev_open(__unused dev_t dev, __unused int flags, __unused int devtype, proc_t p)
{
	int error = 0;

	lck_mtx_lock(&tk_lock);
	if (tk_open) {
		error = EBUSY;
	} else {
		tk_open = true;
		tk_head = tk_tail = 0;
	}
	lck_mtx_unlock(&tk_lock);
	if (error == 0) {
		printf("tvpi-keys: serial input goes to %s[%d] now\n", proc_best_name(p), proc_pid(p));
	}
	return error;
}

static int
tk_dev_close(__unused dev_t dev, __unused int flags, __unused int devtype, __unused proc_t p)
{
	lck_mtx_lock(&tk_lock);
	tk_open = false;
	wakeup(tk_ring);
	lck_mtx_unlock(&tk_lock);
	printf("tvpi-keys: closed; serial input goes to the console again\n");
	return 0;
}

static int
tk_dev_read(__unused dev_t dev, struct uio *uio, int ioflag)
{
	uint8_t buffer[64];
	uint32_t n = 0;
	int error = 0;

	lck_mtx_lock(&tk_lock);
	while (tk_head == tk_tail && tk_open) {
		if (ioflag & IO_NDELAY) {
			lck_mtx_unlock(&tk_lock);
			return EWOULDBLOCK;
		}
		error = msleep(tk_ring, &tk_lock, PCATCH | PSOCK, "tvpikeys", NULL);
		if (error != 0) {
			lck_mtx_unlock(&tk_lock);
			return error;
		}
	}
	while (tk_head != tk_tail && n < sizeof(buffer) && n < uio_resid(uio)) {
		buffer[n++] = tk_ring[tk_head];
		tk_head = (tk_head + 1) % TK_RING;
	}
	lck_mtx_unlock(&tk_lock);
	if (n != 0) {
		error = uiomove((caddr_t)buffer, (int)n, uio);
	}
	return error;
}

/* fcntl(F_SETFL, O_NONBLOCK) asks the device with FIONBIO: read() sees IO_NDELAY, nothing to keep here */
static int
tk_dev_ioctl(__unused dev_t dev, u_long cmd, __unused caddr_t data, __unused int flag, __unused proc_t p)
{
	return cmd == FIONBIO || cmd == FIOASYNC ? 0 : ENOTTY;
}

static const struct cdevsw tk_cdevsw = {
	.d_open = tk_dev_open,
	.d_close = tk_dev_close,
	.d_read = tk_dev_read,
	.d_write = eno_rdwrt,
	.d_ioctl = tk_dev_ioctl,
	.d_stop = eno_stop,
	.d_reset = eno_reset,
	.d_ttys = NULL,
	.d_select = eno_select,
	.d_mmap = eno_mmap,
	.d_strategy = eno_strat,
	.d_type = 0,
};

/* bsd_init(), after bsd_autoconf() */
void tvpi_keys_init(void);
void
tvpi_keys_init(void)
{
	int major = cdevsw_add(-1, &tk_cdevsw);

	if (major < 0) {
		printf("tvpi-keys: cdevsw_add failed\n");
		return;
	}
	if (devfs_make_node(makedev(major, 0), DEVFS_CHAR, UID_ROOT, GID_WHEEL, 0666, "tvpi-keys") == NULL) {
		printf("tvpi-keys: devfs_make_node failed\n");
	}
}

#endif /* ARM64_BOARD_CONFIG_BCM2711 */
