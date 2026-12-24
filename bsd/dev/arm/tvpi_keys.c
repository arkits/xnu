/*
 * tvpi_keys.c -- the keys of the serial console and of a USB keyboard, for the tvOS window server.
 *
 * /dev/tvpi-keys: QEMU's raspi4b has no USB keyboard and no Bluetooth remote, but its serial port does take input.
 * While a program holds the device open, every byte typed on the serial console goes there instead of to /dev/console's
 * tty (which nothing in tvOS reads).
 *
 * /dev/tvpi-hid: while a program holds it open, each key of the USB keyboard or remote (bcm_usb_kbd.h) going down or up
 * is 8 bytes there: usage page and usage (uint16_t each, as in the HID usage tables), then 1 for down or 0 for up
 * (uint32_t). Without a reader those keys are bytes on the serial console.
 *
 * libtvpi, running inside backboardd, reads both and makes HID keyboard events of them (userland/libtvpi in the
 * rpi-xnu project).
 *
 *   open():  one reader at a time (EBUSY otherwise); anyone may open it (mode 0666: backboardd runs as mobile)
 *   read():  blocks until there is something (O_NONBLOCK: EWOULDBLOCK), returns as much as fits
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
static struct tk {
	const char *name, *what;
	uint8_t ring[TK_RING];
	uint32_t head, tail;            /* bytes are taken at head, put at tail; equal: empty */
	bool open;
} tk_devs[2] = {                        /* by minor number */
	{ .name = "tvpi-keys", .what = "serial input" },
	{ .name = "tvpi-hid", .what = "the USB keyboard" },
};

/* All of data or none of it; true if somebody has the device open. */
static bool
tk_put(struct tk *k, const void *data, uint32_t length)
{
	lck_mtx_lock(&tk_lock);
	bool taken = k->open;
	if (taken && length != 0 && (k->head - k->tail - 1) % TK_RING >= length) {
		for (uint32_t i = 0; i < length; i++) {
			k->ring[k->tail] = ((const uint8_t *)data)[i];
			k->tail = (k->tail + 1) % TK_RING;
		}
		wakeup(k);
	}
	lck_mtx_unlock(&tk_lock);
	return taken;
}

/* From the serial console's input thread (cons_cinput): true if the byte was taken here. */
bool tvpi_keys_take(char ch);
bool
tvpi_keys_take(char ch)
{
	return tk_put(&tk_devs[0], &ch, 1);
}

/* From the USB keyboard's thread: a key (usage page << 16 | usage; 0: none, only a question). True: somebody reads them. */
bool tvpi_hid_event(uint32_t page_usage, bool down);
bool
tvpi_hid_event(uint32_t page_usage, bool down)
{
	const struct {
		uint16_t page, usage;
		uint32_t down;
	} event = { (uint16_t)(page_usage >> 16), (uint16_t)page_usage, down };

	return tk_put(&tk_devs[1], &event, page_usage != 0 ? sizeof(event) : 0);
}

static int
tk_dev_open(dev_t dev, __unused int flags, __unused int devtype, proc_t p)
{
	struct tk *k = &tk_devs[minor(dev)];
	int error = 0;

	lck_mtx_lock(&tk_lock);
	if (k->open) {
		error = EBUSY;
	} else {
		k->open = true;
		k->head = k->tail = 0;
	}
	lck_mtx_unlock(&tk_lock);
	if (error == 0) {
		printf("%s: %s goes to %s[%d] now\n", k->name, k->what, proc_best_name(p), proc_pid(p));
	}
	return error;
}

static int
tk_dev_close(dev_t dev, __unused int flags, __unused int devtype, __unused proc_t p)
{
	struct tk *k = &tk_devs[minor(dev)];

	lck_mtx_lock(&tk_lock);
	k->open = false;
	wakeup(k);
	lck_mtx_unlock(&tk_lock);
	printf("%s: closed; %s goes to the console again\n", k->name, k->what);
	return 0;
}

static int
tk_dev_read(dev_t dev, struct uio *uio, int ioflag)
{
	struct tk *k = &tk_devs[minor(dev)];
	uint8_t buffer[64];
	uint32_t n = 0;
	int error = 0;

	lck_mtx_lock(&tk_lock);
	while (k->head == k->tail && k->open) {
		if (ioflag & IO_NDELAY) {
			lck_mtx_unlock(&tk_lock);
			return EWOULDBLOCK;
		}
		error = msleep(k, &tk_lock, PCATCH | PSOCK, "tvpikeys", NULL);
		if (error != 0) {
			lck_mtx_unlock(&tk_lock);
			return error;
		}
	}
	while (k->head != k->tail && n < sizeof(buffer) && n < uio_resid(uio)) {
		buffer[n++] = k->ring[k->head];
		k->head = (k->head + 1) % TK_RING;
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
	for (int i = 0; i < 2; i++) {
		if (devfs_make_node(makedev(major, i), DEVFS_CHAR, UID_ROOT, GID_WHEEL, 0666, "%s", tk_devs[i].name) == NULL) {
			printf("%s: devfs_make_node failed\n", tk_devs[i].name);
		}
	}
}

#endif /* ARM64_BOARD_CONFIG_BCM2711 */
