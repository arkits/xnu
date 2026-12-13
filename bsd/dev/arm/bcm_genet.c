/*
 * bcm_genet.c -- en0 on the Raspberry Pi 4's Ethernet: Broadcom GENET v5 (BCM2711, 0xFD580000) with the
 * BCM54213PE PHY at MDIO address 1, over RGMII.
 *
 * Modelled on U-Boot's drivers/net/bcmgenet.c (a small polled driver for the same MAC) and Linux's
 * drivers/net/ethernet/broadcom/genet/{bcmgenet.c,bcmmii.c} and drivers/net/phy/broadcom.c, whose register
 * names are used below. QEMU gets the same hardware from patches/qemu-pi4-genet.patch (RPX_GENET=1).
 *
 * The MAC: reset (RBUF flush, UMAC soft reset with the loopback that keeps the RX clock stable), RGMII mode
 * for an external PHY, the station address, the MDF address filter (broadcast, our address and the
 * interface's multicast groups; promiscuous past 17), and one receive and one transmit ring: ring 16, the
 * default queue, the only one that is used. GENET keeps its descriptors in registers (256 a direction,
 * three words each: length/status, address low, address high); the rings use the first GENET_NRX and
 * GENET_NTX of them. The buffers are static, 2 KiB each, aligned so that no cache line is shared with
 * anything else, because GENET's DMA is not coherent with the A72's caches: a transmit buffer is cleaned
 * to the point of coherency before the descriptor goes to the hardware, and a receive buffer is cleaned
 * and invalidated before it goes back to the hardware and again before it is read.
 *
 * The PHY: soft reset, the RGMII clock delays (phy-mode "rgmii-rxid" in the Pi 4's device tree, done as
 * Linux does it: the PHY delays RXC, the MAC's "ID mode" delays TXC), autonegotiation advertising 10/100/1000
 * with pause, and a link poll every 500 ms that sets the UMAC's speed and duplex and enables it.
 *
 * It polls: a kernel thread looks at both rings every millisecond (genet_poll_us), as tvpi_vnet does, so no
 * interrupt has to be routed through the GIC. The interrupt controller's sources are masked.
 *
 * The address: the board's own, from the firmware (mailbox tag GET_BOARD_MAC_ADDRESS, the same OTP value
 * the firmware writes into the device tree's local-mac-address), else what the firmware left in the UMAC,
 * else a random locally administered one. The IPv4 configuration: the in-kernel DHCP client (tvpi_dhcp.h),
 * started on link up, until a DHCP client in user space (tvOS's IPConfiguration) takes over.
 *
 * The registry: en0 is also described in IOKit, as an IOEthernetInterface under an IOEthernetController with
 * the station address (iokit/Kernel/MiniIONetworkStack.cpp), which is how SystemConfiguration, and so configd
 * and Settings, learn that there is an Ethernet interface.
 *
 * Boot-args:
 *   genet=0              don't look for the device
 *   genet_base=0x...     its physical address (default 0xFD580000)
 *   genet_mac=xx:..:xx   use this station address
 *   genet_phy=N          PHY address (default 1; 32 = scan)
 *   genet_rgmii=N        clock delays: 0 Linux's rgmii-rxid (PHY RX skew on, PHY TX delay off, MAC ID mode on;
 *                        the default), 1 PHY RX skew and TX delay on, MAC ID mode off, 2 as U-Boot: MAC ID mode
 *                        off, the PHY left as reset/firmware left it
 *   genet_speed=N        advertise at most 10, 100 or 1000 (default 1000)
 *   genet_dhcp=0         leave the interface unconfigured
 *   genet_poll_us=N      how often to look at the rings (default 1000)
 *   genet_trace=N        log the first N frames each way
 *   genet_nosync=1       skip the DMA cache maintenance: only to show that tools/cachecheck (genet=) finds its absence
 *   nettest=1            after the first lease, ping the router; nettest_http=a.b.c.d:port/path[,...] also
 *                        fetches those URLs over TCP and logs each reply's status, size and a hash of its body
 *                        (scripts/test-ethernet.sh)
 */

#include <pexpert/arm64/board_config.h>
#if defined(ARM64_BOARD_CONFIG_BCM2711)

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/kernel.h>
#include <sys/mbuf.h>
#include <sys/socket.h>
#include <sys/sockio.h>
#include <sys/kpi_socket.h>
#include <sys/kpi_mbuf.h>
#include <sys/random.h>
#include <net/if.h>
#include <net/if_arp.h>
#include <net/if_dl.h>
#include <net/if_media.h>
#include <net/if_types.h>
#include <net/ethernet.h>
#include <net/if_ether.h>
#include <net/ether_if_module.h>
#include <net/kpi_interface.h>
#include <net/net_kev.h>
#include <net/dlil.h>
#include <net/bpf.h>
#include <kern/locks.h>
#include <kern/thread.h>
#include <kern/clock.h>
#include <machine/machine_routines.h>
#include <pexpert/pexpert.h>

extern vm_offset_t ml_io_map(vm_offset_t phys_addr, vm_size_t size);
extern uint64_t kvtophys(vm_offset_t va);
extern void FlushPoC_DcacheRegion(vm_offset_t va, size_t length);
extern void CleanPoC_DcacheRegion(vm_offset_t va, size_t length);
extern bool bcm2711_fw_property(uint32_t *words, unsigned count);

#include "tvpi_dhcp.h"

/* iokit/Kernel/MiniIONetworkStack.cpp: en0 in the registry, for SystemConfiguration */
extern bool MiniIONetworkInterfacePublish(const char *prefix, unsigned unit, const uint8_t mac[6], const char *vendor,
    const char *model);

/* SYS */
#define SYS_REV_CTRL            0x0000
#define SYS_PORT_CTRL           0x0004
#define  PORT_MODE_EXT_GPHY     3
#define SYS_RBUF_FLUSH_CTRL     0x0008
/* EXT */
#define EXT_RGMII_OOB_CTRL      0x008c
#define  RGMII_LINK             (1u << 4)
#define  OOB_DISABLE            (1u << 5)
#define  RGMII_MODE_EN          (1u << 6)
#define  ID_MODE_DIS            (1u << 16)
/* INTRL2 */
#define INTRL2_0                0x0200
#define INTRL2_1                0x0240
#define  INTRL2_CPU_CLEAR       0x08
#define  INTRL2_CPU_MASK_SET    0x10
/* RBUF */
#define RBUF_CTRL               0x0300
#define  RBUF_64B_EN            (1u << 0)
#define  RBUF_ALIGN_2B          (1u << 1)
#define RBUF_TBUF_SIZE_CTRL     0x03b4
/* UMAC */
#define UMAC_CMD                0x0808
#define  CMD_TX_EN              (1u << 0)
#define  CMD_RX_EN              (1u << 1)
#define  CMD_SPEED_SHIFT        2
#define  CMD_SPEED_MASK         (3u << CMD_SPEED_SHIFT)
#define  CMD_PROMISC            (1u << 4)
#define  CMD_CRC_FWD            (1u << 6)
#define  CMD_HD_EN              (1u << 10)
#define  CMD_SW_RESET           (1u << 13)
#define  CMD_LCL_LOOP_EN        (1u << 15)
#define UMAC_MAC0               0x080c
#define UMAC_MAC1               0x0810
#define UMAC_MAX_FRAME_LEN      0x0814
#define UMAC_TX_FLUSH           0x0b34
#define UMAC_MIB_CTRL           0x0d80
#define  MIB_RESET_RX           (1u << 0)
#define  MIB_RESET_RUNT         (1u << 1)
#define  MIB_RESET_TX           (1u << 2)
#define UMAC_MDIO_CMD           0x0e14
#define  MDIO_START_BUSY        (1u << 29)
#define  MDIO_READ_FAIL         (1u << 28)
#define  MDIO_RD                (2u << 26)
#define  MDIO_WR                (1u << 26)
#define  MDIO_PMD_SHIFT         21
#define  MDIO_REG_SHIFT         16
#define UMAC_MDF_CTRL           0x0e50
#define UMAC_MDF_ADDR           0x0e54
#define MDF_FILTERS             17

/* DMA: 256 descriptors, then 17 rings' registers (0x40 each), then the engine's */
#define RDMA_BASE               0x2000
#define TDMA_BASE               0x4000
#define DESC_SIZE               12
#define TOTAL_DESC              256
#define DEFAULT_Q               16
#define RING(base)              ((base) + TOTAL_DESC * DESC_SIZE + DEFAULT_Q * 0x40)
#define DMA(base)               ((base) + TOTAL_DESC * DESC_SIZE + (DEFAULT_Q + 1) * 0x40)
#define RDMA_WRITE_PTR          (RING(RDMA_BASE) + 0x00)
#define RDMA_PROD_INDEX         (RING(RDMA_BASE) + 0x08)
#define RDMA_CONS_INDEX         (RING(RDMA_BASE) + 0x0c)
#define RDMA_XON_XOFF_THRESH    (RING(RDMA_BASE) + 0x28)
#define RDMA_READ_PTR           (RING(RDMA_BASE) + 0x2c)
#define TDMA_READ_PTR           (RING(TDMA_BASE) + 0x00)
#define TDMA_CONS_INDEX         (RING(TDMA_BASE) + 0x08)
#define TDMA_PROD_INDEX         (RING(TDMA_BASE) + 0x0c)
#define TDMA_FLOW_PERIOD        (RING(TDMA_BASE) + 0x28)
#define TDMA_WRITE_PTR          (RING(TDMA_BASE) + 0x2c)
#define DMA_RING_BUF_SIZE       0x10    /* in a ring's registers */
#define DMA_START_ADDR          0x14
#define DMA_END_ADDR            0x1c
#define DMA_MBUF_DONE_THRESH    0x24
#define DMA_RING_CFG            0x00    /* in the engine's registers */
#define DMA_CTRL                0x04
#define DMA_STATUS              0x08
#define DMA_SCB_BURST_SIZE      0x0c
#define  DMA_EN                 (1u << 0)
#define  DMA_RING_EN            (1u << (DEFAULT_Q + 1))
#define  DMA_DISABLED           (1u << 0)
#define DMA_INDEX_MASK          0xffff

/* descriptor length/status */
#define DESC_LEN_SHIFT          16
#define DESC_LEN_MASK           0x0fff
#define DESC_OWN                0x8000
#define DESC_EOP                0x4000
#define DESC_SOP                0x2000
#define DESC_TX_APPEND_CRC      0x0040
#define DESC_TX_QTAG            (0x3fu << 7)
#define DESC_RX_ERRORS          0x001f  /* overrun, CRC, receive error, no, length */

/* MII and the BCM54213PE (a BCM54210E to Linux) */
#define MII_BMCR                0
#define  BMCR_RESET             0x8000
#define  BMCR_ANENABLE          0x1000
#define  BMCR_ANRESTART         0x0200
#define MII_BMSR                1
#define  BMSR_LSTATUS           0x0004
#define  BMSR_ANEGCOMPLETE      0x0020
#define MII_PHYSID1             2
#define MII_PHYSID2             3
#define MII_ADVERTISE           4
#define MII_LPA                 5
#define MII_CTRL1000            9
#define  ADV_1000FULL           0x0200
#define MII_STAT1000            10
#define  LPA_1000FULL           0x0800
#define MII_AUXCTL              0x18
#define  AUXCTL_SHDWSEL_MISC    0x07
#define  AUXCTL_MISC_RGMII_SKEW 0x0100
#define  AUXCTL_MISC_WREN       0x8000
#define MII_SHADOW              0x1c
#define  SHD_WRITE              0x8000
#define  SHD_CLK_CTL            0x03
#define  SHD_CLK_GTXCLK_EN      0x0200

#define GENET_NRX               128
#define GENET_NTX               128
#define GENET_BUFSZ             2048
#define GENET_RX_PAD            2       /* RBUF_ALIGN_2B: the IP header lands 4-byte aligned */
#define GENET_MAX_FRAME         1536    /* what Linux sets: 1500 + Ethernet + VLAN + Broadcom tag + FCS + pad */

static uint8_t genet_rxbuf[GENET_NRX][GENET_BUFSZ] __attribute__((aligned(16384)));
static uint8_t genet_txbuf[GENET_NTX][GENET_BUFSZ] __attribute__((aligned(16384)));

static vm_offset_t gbase;
static ifnet_t genet_ifp;
static uint8_t genet_mac[ETHER_ADDR_LEN];
static uint32_t genet_poll_us = 1000, genet_trace, genet_phy_addr = 1, genet_rgmii, genet_speed = 1000;
static unsigned genet_rx_c, genet_rx_ptr;               /* receive: consumer index, descriptor */
static unsigned genet_tx_p, genet_tx_c, genet_tx_ptr;   /* transmit: producer and consumer indices, descriptor */
static bool genet_link_up, genet_mdf_dirty;
static uint32_t genet_nosync;

/* DMA buffers and the caches: clean (before GENET reads) or clean and invalidate (around GENET's writes) */
static void
genet_dma_clean(void *p, size_t len)
{
	if (!genet_nosync) {
		CleanPoC_DcacheRegion((vm_offset_t)p, len);
	}
}

static void
genet_dma_flush(void *p, size_t len)
{
	if (!genet_nosync) {
		FlushPoC_DcacheRegion((vm_offset_t)p, len);
	}
}
static unsigned genet_link_mbps;
static bool genet_link_fdx;
static uint32_t genet_rx_count, genet_tx_count, genet_rx_errors, genet_tx_drops, genet_rx_drops;

static LCK_GRP_DECLARE(genet_lck_grp, "bcm_genet");
static LCK_MTX_DECLARE(genet_tx_lock, &genet_lck_grp);

static inline uint32_t
gr(uint32_t off)
{
	uint32_t v = *(volatile uint32_t *)(gbase + off);
	__asm__ volatile ("dmb sy" ::: "memory");
	return v;
}

static inline void
gw(uint32_t off, uint32_t v)
{
	__asm__ volatile ("dsb sy" ::: "memory");
	*(volatile uint32_t *)(gbase + off) = v;
}

static uint64_t
genet_us(void)
{
	uint64_t ns;
	absolutetime_to_nanoseconds(mach_absolute_time(), &ns);
	return ns / 1000;
}

/* ---- MDIO and the PHY ---- */

static bool
mdio_wait(void)
{
	uint64_t end = genet_us() + 20000;
	while (gr(UMAC_MDIO_CMD) & MDIO_START_BUSY) {
		if (genet_us() > end) {
			return false;
		}
		delay(2);
	}
	return true;
}

static int
mdio_read_at(unsigned phy, unsigned reg)
{
	gw(UMAC_MDIO_CMD, MDIO_RD | (phy << MDIO_PMD_SHIFT) | (reg << MDIO_REG_SHIFT));
	gw(UMAC_MDIO_CMD, gr(UMAC_MDIO_CMD) | MDIO_START_BUSY);
	if (!mdio_wait()) {
		return -1;
	}
	uint32_t v = gr(UMAC_MDIO_CMD);
	return (v & MDIO_READ_FAIL) ? -1 : (int)(v & 0xffff);
}

static int
mdio_read(unsigned reg)
{
	return mdio_read_at(genet_phy_addr, reg);
}

static bool
mdio_write(unsigned reg, uint16_t val)
{
	gw(UMAC_MDIO_CMD, MDIO_WR | (genet_phy_addr << MDIO_PMD_SHIFT) | (reg << MDIO_REG_SHIFT) | val);
	gw(UMAC_MDIO_CMD, gr(UMAC_MDIO_CMD) | MDIO_START_BUSY);
	return mdio_wait();
}

/* The RGMII clock delays, as Linux's bcm54xx_config_clock_delay does them for the PHY. */
static void
phy_clock_delays(void)
{
	if (genet_rgmii == 2) {
		return;
	}
	/* AUXCTL MISC shadow: select it for reading, then write it back with the RX skew on */
	(void)mdio_write(MII_AUXCTL, AUXCTL_SHDWSEL_MISC | (AUXCTL_SHDWSEL_MISC << 12));
	int misc = mdio_read(MII_AUXCTL);
	if (misc >= 0) {
		(void)mdio_write(MII_AUXCTL, (uint16_t)((misc | AUXCTL_MISC_WREN | AUXCTL_MISC_RGMII_SKEW) & ~7) |
		    AUXCTL_SHDWSEL_MISC);
	}
	/* shadow 0x03, clock control: the PHY's own TX clock delay off (rgmii-rxid) or on */
	(void)mdio_write(MII_SHADOW, SHD_CLK_CTL << 10);
	int clk = mdio_read(MII_SHADOW);
	if (clk >= 0) {
		clk &= 0x3ff;
		clk = genet_rgmii == 1 ? (clk | SHD_CLK_GTXCLK_EN) : (clk & ~SHD_CLK_GTXCLK_EN);
		(void)mdio_write(MII_SHADOW, (uint16_t)(SHD_WRITE | (SHD_CLK_CTL << 10) | clk));
	}
}

static bool
phy_init(void)
{
	int id1, id2;

	if (genet_phy_addr >= 32) {
		for (genet_phy_addr = 0; genet_phy_addr < 32; genet_phy_addr++) {
			id1 = mdio_read(MII_PHYSID1);
			if (id1 > 0 && id1 != 0xffff) {
				break;
			}
		}
	}
	id1 = mdio_read(MII_PHYSID1);
	id2 = mdio_read(MII_PHYSID2);
	if (id1 <= 0 || id1 == 0xffff) {
		printf("genet: no PHY at MDIO address %u\n", genet_phy_addr);
		return false;
	}
	(void)mdio_write(MII_BMCR, BMCR_RESET);
	uint64_t end = genet_us() + 500000;
	while ((mdio_read(MII_BMCR) & BMCR_RESET) && genet_us() < end) {
		delay(1000);
	}
	phy_clock_delays();

	uint16_t adv = 0x01e1 | 0x0400;                 /* 10/100 half and full, pause */
	if (genet_speed < 100) {
		adv = 0x0061 | 0x0400;
	}
	(void)mdio_write(MII_ADVERTISE, adv);
	int c1000 = mdio_read(MII_CTRL1000);
	if (c1000 >= 0) {
		c1000 &= ~0x0300;                       /* GENET does not do 1000 half duplex */
		if (genet_speed >= 1000) {
			c1000 |= ADV_1000FULL;
		}
		(void)mdio_write(MII_CTRL1000, (uint16_t)c1000);
	}
	(void)mdio_write(MII_BMCR, BMCR_ANENABLE | BMCR_ANRESTART);
	printf("genet: PHY %04x:%04x at MDIO address %u, autonegotiating (%s)\n", id1, id2, genet_phy_addr,
	    genet_rgmii == 0 ? "rgmii-rxid" : genet_rgmii == 1 ? "PHY delays both clocks" : "PHY untouched");
	return true;
}

/* ---- the address filter ---- */

static int genet_mdf_n;

static void
mdf_add(const uint8_t *a)
{
	if (genet_mdf_n < MDF_FILTERS) {
		gw(UMAC_MDF_ADDR + genet_mdf_n * 8, (uint32_t)a[0] << 8 | a[1]);
		gw(UMAC_MDF_ADDR + genet_mdf_n * 8 + 4, (uint32_t)a[2] << 24 | (uint32_t)a[3] << 16 | (uint32_t)a[4] << 8 | a[5]);
	}
	genet_mdf_n++;
}

/* Broadcast, our address and the multicast groups joined, in the MDF; promiscuous if they don't fit. */
static void
genet_set_rx_mode(void)
{
	static const uint8_t bcast[ETHER_ADDR_LEN] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };
	ifmultiaddr_t *maddrs = NULL;
	bool promisc = genet_ifp && (ifnet_flags(genet_ifp) & (IFF_PROMISC | IFF_ALLMULTI));

	genet_mdf_dirty = false;
	genet_mdf_n = 0;
	mdf_add(bcast);
	mdf_add(genet_mac);
	if (!promisc && genet_ifp && ifnet_get_multicast_list(genet_ifp, &maddrs) == 0) {
		for (int i = 0; maddrs[i] != NULL; i++) {
			struct sockaddr_dl sdl;
			/* a protocol's group has its link-layer address alongside; a link-layer group is one */
			bzero(&sdl, sizeof(sdl));
			if ((ifmaddr_lladdress(maddrs[i], (struct sockaddr *)&sdl, sizeof(sdl)) == 0 ||
			    ifmaddr_address(maddrs[i], (struct sockaddr *)&sdl, sizeof(sdl)) == 0) &&
			    sdl.sdl_family == AF_LINK && sdl.sdl_alen == ETHER_ADDR_LEN) {
				mdf_add((const uint8_t *)LLADDR(&sdl));
			}
		}
		ifnet_free_multicast_list(maddrs);
	}
	uint32_t cmd = gr(UMAC_CMD);
	if (promisc || genet_mdf_n > MDF_FILTERS) {
		gw(UMAC_CMD, cmd | CMD_PROMISC);
		gw(UMAC_MDF_CTRL, 0);
	} else {
		gw(UMAC_CMD, cmd & ~CMD_PROMISC);
		/* filter i is enabled by bit 16 - i */
		gw(UMAC_MDF_CTRL, ((1u << MDF_FILTERS) - 1) & ~((1u << (MDF_FILTERS - genet_mdf_n)) - 1));
	}
}

/* ---- rings ---- */

static void
genet_dma_stop(void)
{
	gw(DMA(TDMA_BASE) + DMA_CTRL, gr(DMA(TDMA_BASE) + DMA_CTRL) & ~DMA_EN);
	gw(DMA(RDMA_BASE) + DMA_CTRL, gr(DMA(RDMA_BASE) + DMA_CTRL) & ~DMA_EN);
	uint64_t end = genet_us() + 10000;
	while (!(gr(DMA(TDMA_BASE) + DMA_STATUS) & DMA_DISABLED) || !(gr(DMA(RDMA_BASE) + DMA_STATUS) & DMA_DISABLED)) {
		if (genet_us() > end) {
			printf("genet: DMA does not stop (rx %x tx %x)\n", gr(DMA(RDMA_BASE) + DMA_STATUS),
			    gr(DMA(TDMA_BASE) + DMA_STATUS));
			break;
		}
		delay(10);
	}
	gw(UMAC_TX_FLUSH, 1);
	delay(10);
	gw(UMAC_TX_FLUSH, 0);
}

static void
genet_rings_init(void)
{
	/* receive: every buffer to the hardware */
	for (unsigned i = 0; i < GENET_NRX; i++) {
		uint64_t pa = kvtophys((vm_offset_t)genet_rxbuf[i]);
		uint32_t d = RDMA_BASE + i * DESC_SIZE;

		genet_dma_flush(genet_rxbuf[i], GENET_BUFSZ);
		gw(d + 4, (uint32_t)pa);
		gw(d + 8, (uint32_t)(pa >> 32));
		gw(d, (GENET_BUFSZ << DESC_LEN_SHIFT) | DESC_OWN);
	}
	gw(DMA(RDMA_BASE) + DMA_SCB_BURST_SIZE, 8);
	gw(RING(RDMA_BASE) + DMA_START_ADDR, 0);
	gw(RDMA_READ_PTR, 0);
	gw(RDMA_WRITE_PTR, 0);
	gw(RING(RDMA_BASE) + DMA_END_ADDR, GENET_NRX * DESC_SIZE / 4 - 1);
	/* Linux zeroes the indices; U-Boot found the producer index can't always be: follow whatever it reads */
	gw(RDMA_PROD_INDEX, 0);
	genet_rx_c = gr(RDMA_PROD_INDEX) & DMA_INDEX_MASK;
	gw(RDMA_CONS_INDEX, genet_rx_c);
	genet_rx_ptr = 0;
	gw(RING(RDMA_BASE) + DMA_RING_BUF_SIZE, (GENET_NRX << 16) | GENET_BUFSZ);
	gw(RDMA_XON_XOFF_THRESH, (5u << 16) | (GENET_NRX >> 4));
	gw(DMA(RDMA_BASE) + DMA_RING_CFG, 1u << DEFAULT_Q);

	/* transmit */
	gw(DMA(TDMA_BASE) + DMA_SCB_BURST_SIZE, 8);
	gw(RING(TDMA_BASE) + DMA_START_ADDR, 0);
	gw(TDMA_READ_PTR, 0);
	gw(TDMA_WRITE_PTR, 0);
	gw(RING(TDMA_BASE) + DMA_END_ADDR, GENET_NTX * DESC_SIZE / 4 - 1);
	gw(TDMA_CONS_INDEX, 0);
	genet_tx_c = genet_tx_p = gr(TDMA_CONS_INDEX) & DMA_INDEX_MASK;
	gw(TDMA_PROD_INDEX, genet_tx_p);
	genet_tx_ptr = 0;
	gw(RING(TDMA_BASE) + DMA_MBUF_DONE_THRESH, 1);
	gw(TDMA_FLOW_PERIOD, 0);
	gw(RING(TDMA_BASE) + DMA_RING_BUF_SIZE, (GENET_NTX << 16) | GENET_BUFSZ);
	gw(DMA(TDMA_BASE) + DMA_RING_CFG, 1u << DEFAULT_Q);

	gw(DMA(TDMA_BASE) + DMA_CTRL, DMA_EN | DMA_RING_EN);
	gw(DMA(RDMA_BASE) + DMA_CTRL, gr(DMA(RDMA_BASE) + DMA_CTRL) | DMA_EN | DMA_RING_EN);
}

/* Descriptors the hardware has sent. Under genet_tx_lock. */
static void
genet_tx_reclaim(void)
{
	genet_tx_c = gr(TDMA_CONS_INDEX) & DMA_INDEX_MASK;
}

static unsigned
genet_tx_free(void)
{
	return GENET_NTX - ((genet_tx_p - genet_tx_c) & DMA_INDEX_MASK);
}

/* One frame, already in the next transmit buffer, to the hardware. Under genet_tx_lock. */
static void
genet_tx_queue(unsigned len)
{
	unsigned d = genet_tx_ptr;
	uint8_t *buf = genet_txbuf[d];

	if (len < ETHER_MIN_LEN - ETHER_CRC_LEN) {     /* pad to 60: the MAC appends only the FCS */
		bzero(buf + len, ETHER_MIN_LEN - ETHER_CRC_LEN - len);
		len = ETHER_MIN_LEN - ETHER_CRC_LEN;
	}
	genet_dma_clean(buf, len);
	__asm__ volatile ("dsb sy" ::: "memory");
	uint64_t pa = kvtophys((vm_offset_t)buf);
	uint32_t ds = TDMA_BASE + d * DESC_SIZE;
	gw(ds + 4, (uint32_t)pa);
	gw(ds + 8, (uint32_t)(pa >> 32));
	gw(ds, (len << DESC_LEN_SHIFT) | DESC_TX_QTAG | DESC_TX_APPEND_CRC | DESC_SOP | DESC_EOP);
	genet_tx_ptr = (d + 1) % GENET_NTX;
	genet_tx_p = (genet_tx_p + 1) & DMA_INDEX_MASK;
	gw(TDMA_PROD_INDEX, genet_tx_p);
	genet_tx_count++;
	if (genet_trace && genet_tx_count <= genet_trace) {
		printf("genet: tx %u bytes, type 0x%02x%02x to %02x:%02x:%02x:%02x:%02x:%02x\n", len, buf[12], buf[13],
		    buf[0], buf[1], buf[2], buf[3], buf[4], buf[5]);
	}
}

/* A frame built in the kernel (the DHCP client's), straight to the wire. */
static void
genet_xmit_raw(const uint8_t *frame, size_t len)
{
	if (len > GENET_BUFSZ || !genet_link_up) {
		return;
	}
	lck_mtx_lock(&genet_tx_lock);
	if (genet_tx_free() == 0) {
		genet_tx_reclaim();
	}
	if (genet_tx_free() > 0) {
		memcpy(genet_txbuf[genet_tx_ptr], frame, len);
		genet_tx_queue((unsigned)len);
	} else {
		genet_tx_drops++;
	}
	lck_mtx_unlock(&genet_tx_lock);
}

static errno_t
genet_output(ifnet_t ifp, mbuf_t m)
{
	size_t len = mbuf_pkthdr_len(m);

	if (len > GENET_BUFSZ || !genet_link_up) {
		genet_tx_drops++;
		ifnet_stat_increment_out(ifp, 0, 0, 1);
		mbuf_freem(m);
		return genet_link_up ? EMSGSIZE : ENETDOWN;
	}
	lck_mtx_lock(&genet_tx_lock);
	if (genet_tx_free() == 0) {
		genet_tx_reclaim();
	}
	if (genet_tx_free() == 0) {
		lck_mtx_unlock(&genet_tx_lock);
		genet_tx_drops++;
		ifnet_stat_increment_out(ifp, 0, 0, 1);
		mbuf_freem(m);
		return ENOBUFS;
	}
	mbuf_copydata(m, 0, len, genet_txbuf[genet_tx_ptr]);
	dhcp_output(genet_txbuf[genet_tx_ptr], len);
	genet_tx_queue((unsigned)len);
	lck_mtx_unlock(&genet_tx_lock);

	if (ifp->if_bpf != NULL) {
		bpf_tap_out(ifp, DLT_EN10MB, m, NULL, 0);
	}
	ifnet_stat_increment_out(ifp, 1, (uint32_t)len, 0);
	mbuf_freem(m);
	return 0;
}

/* Frames the hardware has written: to the DHCP client or up the stack, and the buffers back. */
static void
genet_rx_poll(void)
{
	unsigned p = gr(RDMA_PROD_INDEX) & DMA_INDEX_MASK, done = 0;

	while (genet_rx_c != p && done < GENET_NRX) {
		unsigned d = genet_rx_ptr;
		uint32_t ls = gr(RDMA_BASE + d * DESC_SIZE);
		unsigned len = (ls >> DESC_LEN_SHIFT) & DESC_LEN_MASK;
		uint8_t *buf = genet_rxbuf[d];
		mbuf_t m = NULL;

		genet_dma_flush(buf, GENET_BUFSZ);
		if ((ls & (DESC_SOP | DESC_EOP)) != (DESC_SOP | DESC_EOP) || (ls & DESC_RX_ERRORS) ||
		    len < GENET_RX_PAD + ETHER_HDR_LEN || len > GENET_BUFSZ) {
			genet_rx_errors++;
		} else {
			uint8_t *frame = buf + GENET_RX_PAD;
			size_t flen = len - GENET_RX_PAD;

			genet_rx_count++;
			if (genet_trace && genet_rx_count <= genet_trace) {
				printf("genet: rx %zu bytes, type 0x%02x%02x from %02x:%02x:%02x:%02x:%02x:%02x\n", flen,
				    frame[12], frame[13], frame[6], frame[7], frame[8], frame[9], frame[10], frame[11]);
			}
			if (dhcp_input(frame, flen)) {
				ifnet_stat_increment_in(genet_ifp, 1, (uint32_t)flen, 0);
			} else if (mbuf_gethdr(MBUF_DONTWAIT, MBUF_TYPE_DATA, &m) == 0 &&
			    mbuf_mclget(MBUF_DONTWAIT, MBUF_TYPE_DATA, &m) == 0 && (mbuf_flags(m) & MBUF_EXT)) {
				uint8_t *data = mbuf_data(m);

				memcpy(data, frame, flen);
				mbuf_setlen(m, flen);
				mbuf_pkthdr_setlen(m, flen);
				mbuf_pkthdr_setrcvif(m, genet_ifp);
				mbuf_pkthdr_setheader(m, data);
				if (genet_ifp->if_bpf != NULL) {
					bpf_tap_in(genet_ifp, DLT_EN10MB, m, NULL, 0);
				}
				mbuf_adj(m, ETHER_HDR_LEN);
				struct ifnet_stat_increment_param stats = { .packets_in = 1, .bytes_in = (uint32_t)flen };
				ifnet_input(genet_ifp, m, &stats);
				m = NULL;
			} else {
				genet_rx_drops++;
			}
			if (m != NULL) {
				mbuf_freem(m);
			}
		}
		/* back to the hardware: the CPU only read it, but a line may have been fetched meanwhile */
		genet_dma_flush(buf, GENET_BUFSZ);
		genet_rx_ptr = (d + 1) % GENET_NRX;
		genet_rx_c = (genet_rx_c + 1) & DMA_INDEX_MASK;
		gw(RDMA_CONS_INDEX, genet_rx_c);
		done++;
	}
}

/* ---- link ---- */

static void
genet_link_poll(void)
{
	(void)mdio_read(MII_BMSR);                      /* the link bit latches low: read twice */
	int bmsr = mdio_read(MII_BMSR);
	bool up = bmsr >= 0 && (bmsr & BMSR_LSTATUS) && (bmsr & BMSR_ANEGCOMPLETE);

	if (up == genet_link_up) {
		return;
	}
	if (up) {
		int lpa = mdio_read(MII_LPA), adv = mdio_read(MII_ADVERTISE);
		int s1000 = mdio_read(MII_STAT1000), c1000 = mdio_read(MII_CTRL1000);
		int common = (lpa < 0 || adv < 0) ? 0 : (lpa & adv);
		uint32_t speed;

		if (s1000 >= 0 && c1000 >= 0 && (s1000 & LPA_1000FULL) && (c1000 & ADV_1000FULL)) {
			genet_link_mbps = 1000, genet_link_fdx = true, speed = 2;
		} else if (common & 0x0100) {
			genet_link_mbps = 100, genet_link_fdx = true, speed = 1;
		} else if (common & 0x0080) {
			genet_link_mbps = 100, genet_link_fdx = false, speed = 1;
		} else if (common & 0x0040) {
			genet_link_mbps = 10, genet_link_fdx = true, speed = 0;
		} else {
			genet_link_mbps = 10, genet_link_fdx = false, speed = 0;
		}
		uint32_t oob = gr(EXT_RGMII_OOB_CTRL) & ~(OOB_DISABLE | ID_MODE_DIS);
		gw(EXT_RGMII_OOB_CTRL, oob | RGMII_MODE_EN | RGMII_LINK | (genet_rgmii ? ID_MODE_DIS : 0));
		uint32_t cmd = gr(UMAC_CMD) & ~(CMD_SPEED_MASK | CMD_HD_EN | CMD_SW_RESET | CMD_LCL_LOOP_EN | CMD_CRC_FWD);
		gw(UMAC_CMD, cmd | (speed << CMD_SPEED_SHIFT) | (genet_link_fdx ? 0 : CMD_HD_EN) | CMD_TX_EN | CMD_RX_EN);
		genet_link_up = true;
		printf("genet: link up, %u Mb/s %s duplex\n", genet_link_mbps, genet_link_fdx ? "full" : "half");
		dlil_post_msg(genet_ifp, KEV_DL_SUBCLASS, KEV_DL_LINK_ON, NULL, 0, FALSE);
	} else {
		genet_link_up = false;
		gw(EXT_RGMII_OOB_CTRL, gr(EXT_RGMII_OOB_CTRL) & ~RGMII_LINK);
		printf("genet: link down\n");
		dlil_post_msg(genet_ifp, KEV_DL_SUBCLASS, KEV_DL_LINK_OFF, NULL, 0, FALSE);
	}
	dhcp_link(up);
}

/* ---- the interface ---- */

static int
genet_media(void)
{
	if (!genet_link_up) {
		return IFM_ETHER;
	}
	int sub = genet_link_mbps == 1000 ? IFM_1000_T : genet_link_mbps == 100 ? IFM_100_TX : IFM_10_T;
	return IFM_ETHER | sub | (genet_link_fdx ? IFM_FDX : IFM_HDX);
}

static errno_t
genet_ioctl(ifnet_t ifp, unsigned long cmd, void *data)
{
	struct ifreq *ifr = (struct ifreq *)data;

	switch (cmd) {
	case SIOCSIFADDR:
		ifnet_set_flags(ifp, IFF_UP, IFF_UP);
		return 0;
	case SIOCSIFFLAGS:
		ifnet_set_flags(ifp, (ifnet_flags(ifp) & IFF_UP) ? IFF_RUNNING : 0, IFF_RUNNING);
		genet_mdf_dirty = true;
		return 0;
	case SIOCSIFMTU:
		if (ifr->ifr_mtu < 68 || ifr->ifr_mtu > ETHERMTU) {
			return EINVAL;
		}
		return ifnet_set_mtu(ifp, ifr->ifr_mtu);
	case SIOCGIFDEVMTU:
		ifr->ifr_devmtu.ifdm_current = ifnet_mtu(ifp);
		ifr->ifr_devmtu.ifdm_min = 68;
		ifr->ifr_devmtu.ifdm_max = ETHERMTU;
		return 0;
	case SIOCADDMULTI:
	case SIOCDELMULTI:
		genet_mdf_dirty = true;         /* the polling thread rewrites the filter */
		return 0;
	case SIOCGIFMEDIA32:
	case SIOCGIFMEDIA64: {
		struct ifmediareq32 *ifmr = (struct ifmediareq32 *)data;
		user_addr_t list = cmd == SIOCGIFMEDIA64 ? ((struct ifmediareq64 *)data)->ifmu_ulist :
		    CAST_USER_ADDR_T(ifmr->ifmu_ulist);
		int media = genet_media();

		ifmr->ifm_current = media;
		ifmr->ifm_active = media;
		ifmr->ifm_mask = 0;
		ifmr->ifm_status = IFM_AVALID | (genet_link_up ? IFM_ACTIVE : 0);
		if (list != USER_ADDR_NULL && ifmr->ifm_count > 0) {
			ifmr->ifm_count = 1;
			return copyout(&media, list, sizeof(media));
		}
		ifmr->ifm_count = 1;
		return 0;
	}
	default:
		return EOPNOTSUPP;
	}
}

static void
genet_detach(__unused ifnet_t ifp)
{
}

/* ---- the self-test (nettest=1): ping the router, and fetch nettest_http ---- */

static void
genet_ping(uint32_t to)
{
	socket_t so = NULL;
	char a[16];
	unsigned replies = 0;

	if (sock_socket(PF_INET, SOCK_DGRAM, IPPROTO_ICMP, NULL, NULL, &so) != 0) {
		printf("nettest: no ICMP socket\n");
		return;
	}
	struct timeval tv = { .tv_sec = 2, .tv_usec = 0 };
	(void)sock_setsockopt(so, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
	struct sockaddr_in sin;
	dh_sin(&sin, to);
	for (unsigned seq = 1; seq <= 3; seq++) {
		uint8_t pkt[64], rep[256];
		bzero(pkt, sizeof(pkt));
		pkt[0] = ICMP_ECHO;
		put16(pkt + 4, 0x7470);                 /* "tp" */
		put16(pkt + 6, (uint16_t)seq);
		memcpy(pkt + 8, "rpi-xnu genet nettest", 21);
		put16(pkt + 2, dh_cksum(pkt, sizeof(pkt), 0));
		struct iovec iov = { .iov_base = pkt, .iov_len = sizeof(pkt) };
		struct msghdr mh;
		size_t n = 0;
		bzero(&mh, sizeof(mh));
		mh.msg_name = &sin;
		mh.msg_namelen = sizeof(sin);
		mh.msg_iov = &iov;
		mh.msg_iovlen = 1;
		uint64_t t0 = genet_us();
		int err = sock_send(so, &mh, 0, &n);
		if (err) {
			printf("nettest: ping %s: send error %d\n", dh_ip(to, a), err);
			continue;
		}
		for (;;) {
			struct iovec riov = { .iov_base = rep, .iov_len = sizeof(rep) };
			bzero(&mh, sizeof(mh));
			mh.msg_iov = &riov;
			mh.msg_iovlen = 1;
			n = 0;
			if (sock_receive(so, &mh, 0, &n) != 0 || n == 0) {
				printf("nettest: ping %s seq %u: no reply\n", dh_ip(to, a), seq);
				break;
			}
			const uint8_t *icmp = rep;
			if ((rep[0] >> 4) == 4 && n >= (size_t)(rep[0] & 0xf) * 4 + 8) {
				icmp = rep + (rep[0] & 0xf) * 4;        /* the IP header comes too */
			}
			if (icmp[0] == ICMP_ECHOREPLY && (icmp[6] << 8 | icmp[7]) == seq) {
				printf("nettest: ping %s seq %u: reply in %llu us\n", dh_ip(to, a), seq, genet_us() - t0);
				replies++;
				break;
			}
		}
	}
	sock_close(so);
	printf("nettest: ping %s: %u/3 replies\n", dh_ip(to, a), replies);
}

/* Numbers from a boot-arg: the next one in base 10 or 16, and where it ended. */
static const char *
genet_num(const char *p, unsigned base, unsigned *out)
{
	unsigned v = 0, n = 0;
	for (;; p++, n++) {
		unsigned c = (unsigned char)*p, dv;
		if (c >= '0' && c <= '9') {
			dv = c - '0';
		} else if (base == 16 && (c | 0x20) >= 'a' && (c | 0x20) <= 'f') {
			dv = (c | 0x20) - 'a' + 10;
		} else {
			break;
		}
		v = v * base + dv;
	}
	*out = v;
	return n ? p : NULL;
}

/* nettest_http=a.b.c.d:port/path: GET it, log the status line, the size and the first line of the body. */
static void
genet_http(const char *url)
{
	unsigned a, b, c, d, port = 80;
	char path[64] = "/";
	const char *slash = strchr(url, '/');

	const char *p = url;
	if (!(p = genet_num(p, 10, &a)) || *p++ != '.' || !(p = genet_num(p, 10, &b)) || *p++ != '.' ||
	    !(p = genet_num(p, 10, &c)) || *p++ != '.' || !(p = genet_num(p, 10, &d)) ||
	    (*p == ':' && !genet_num(p + 1, 10, &port))) {
		printf("nettest: bad nettest_http %s\n", url);
		return;
	}
	if (slash) {
		strlcpy(path, slash, sizeof(path));
	}
	socket_t so = NULL;
	if (sock_socket(PF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, NULL, &so) != 0) {
		printf("nettest: no TCP socket\n");
		return;
	}
	struct timeval tv = { .tv_sec = 5, .tv_usec = 0 };
	(void)sock_setsockopt(so, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
	(void)sock_setsockopt(so, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
	struct sockaddr_in sin;
	dh_sin(&sin, a << 24 | b << 16 | c << 8 | d);
	sin.sin_port = htons((uint16_t)port);
	int err = sock_connect(so, (struct sockaddr *)&sin, 0);
	if (err) {
		printf("nettest: http %s: connect error %d\n", url, err);
		sock_close(so);
		return;
	}
	char req[160];
	int rl = snprintf(req, sizeof(req), "GET %s HTTP/1.0\r\nHost: %u.%u.%u.%u\r\nUser-Agent: rpi-xnu-genet\r\n\r\n", path,
	    a, b, c, d);
	struct iovec iov = { .iov_base = req, .iov_len = (size_t)rl };
	struct msghdr mh;
	size_t n = 0, total = 0;
	bzero(&mh, sizeof(mh));
	mh.msg_iov = &iov;
	mh.msg_iovlen = 1;
	err = sock_send(so, &mh, 0, &n);
	/* the head of the reply (status line, headers, the body's first line) stays in resp; the whole body is hashed */
	static char resp[8192], chunk[16384];
	size_t kept = 0, body_bytes = 0;
	uint32_t fnv = 2166136261u;             /* FNV-1a over the body */
	int hdr_end = -1;
	uint64_t t0 = genet_us();
	while (!err) {
		struct iovec riov = { .iov_base = chunk, .iov_len = sizeof(chunk) };
		bzero(&mh, sizeof(mh));
		mh.msg_iov = &riov;
		mh.msg_iovlen = 1;
		n = 0;
		if (sock_receive(so, &mh, 0, &n) != 0 || n == 0) {
			break;
		}
		for (size_t i = 0; i < n; i++, total++) {
			if (kept < sizeof(resp) - 1) {
				resp[kept++] = chunk[i];
			}
			if (hdr_end >= 0) {
				fnv = (fnv ^ (uint8_t)chunk[i]) * 16777619u;
				body_bytes++;
			} else if (total >= 3 && kept == total + 1 && resp[total - 3] == '\r' && resp[total - 2] == '\n' &&
			    resp[total - 1] == '\r' && resp[total] == '\n') {
				hdr_end = (int)total + 1;
			}
		}
	}
	uint64_t us = genet_us() - t0;
	sock_close(so);
	resp[kept] = 0;
	char *eol = strnstr(resp, "\r\n", kept + 1), *body = hdr_end >= 0 && (size_t)hdr_end < kept ? resp + hdr_end : NULL;
	if (eol) {
		*eol = 0;
	}
	if (body) {
		for (char *c = body; *c; c++) {
			if (*c == '\n' || *c == '\r' || c - body >= 48) {
				*c = 0;
				break;
			}
			if (*c < ' ' || *c > '~') {
				*c = '.';
			}
		}
	}
	printf("nettest: http %s: %s, %zu bytes, body %zu bytes fnv1a %08x in %llu ms (%llu KB/s); body: %s\n", url,
	    total ? resp : "(nothing)", total, body_bytes, fnv, us / 1000, us ? (uint64_t)total * 1000 / us : 0,
	    body ? body : "");
}

static void
genet_nettest_thread(__unused void *arg, __unused wait_result_t wr)
{
	char url[160] = "";

	(void)PE_parse_boot_argn("nettest_http", url, sizeof(url));
	while (dh.leases == 0 || dh.apply) {
		delay(100000);
	}
	delay(500000);
	printf("nettest: lease %s\n", tvpi_lease);
	if (dh.router) {
		genet_ping(dh.router);
	}
	for (char *u = url, *next; u && *u; u = next) {
		next = strchr(u, ',');
		if (next) {
			*next++ = 0;
		}
		genet_http(u);
	}
	printf("nettest: done: rx %u tx %u frames, %u rx errors, %u rx drops, %u tx drops\n", genet_rx_count,
	    genet_tx_count, genet_rx_errors, genet_rx_drops, genet_tx_drops);
}

/* ---- the thread ---- */

static void
genet_thread(__unused void *arg, __unused wait_result_t wr)
{
	uint32_t want_dhcp = 1;
	uint64_t next_phy = 0;

	(void)PE_parse_boot_argn("genet_dhcp", &want_dhcp, sizeof(want_dhcp));
	for (;;) {
		uint64_t now = genet_us();
		if (now >= next_phy) {
			genet_link_poll();
			next_phy = now + 500000;
		}
		if (genet_mdf_dirty) {
			genet_set_rx_mode();
		}
		genet_rx_poll();
		lck_mtx_lock(&genet_tx_lock);
		genet_tx_reclaim();
		lck_mtx_unlock(&genet_tx_lock);
		if (want_dhcp) {
			dhcp_tick();
		}
		delay_for_interval(genet_poll_us, NSEC_PER_USEC);
	}
}

/* ---- the station address ---- */

static bool
genet_mac_ok(const uint8_t *a)
{
	static const uint8_t zero[ETHER_ADDR_LEN];
	return memcmp(a, zero, ETHER_ADDR_LEN) != 0 && !(a[0] & 1);
}

static const char *
genet_choose_mac(void)
{
	char arg[32];
	unsigned m[6];

	if (PE_parse_boot_argn("genet_mac", arg, sizeof(arg))) {
		const char *p = arg;
		int i;
		for (i = 0; i < 6 && (p = genet_num(p, 16, &m[i])) != NULL && (i == 5 || *p++ == ':'); i++) {
			genet_mac[i] = (uint8_t)m[i];
		}
		if (i == 6 && genet_mac_ok(genet_mac)) {
			return "boot-arg";
		}
	}
	/* the firmware's: GET_BOARD_MAC_ADDRESS */
	uint32_t w[8] = { sizeof(w), 0, 0x00010003, 8, 0, 0, 0, 0 };
	if (bcm2711_fw_property(w, 8) && (w[4] & 0x80000000U)) {
		memcpy(genet_mac, &w[5], ETHER_ADDR_LEN);
		if (genet_mac_ok(genet_mac)) {
			return "firmware";
		}
	}
	/* what the firmware or a boot loader left in the UMAC */
	uint32_t m0 = gr(UMAC_MAC0), m1 = gr(UMAC_MAC1);
	uint8_t u[ETHER_ADDR_LEN] = { (uint8_t)(m0 >> 24), (uint8_t)(m0 >> 16), (uint8_t)(m0 >> 8), (uint8_t)m0,
		                      (uint8_t)(m1 >> 8), (uint8_t)m1 };
	if (genet_mac_ok(u)) {
		memcpy(genet_mac, u, ETHER_ADDR_LEN);
		return "UMAC";
	}
	read_frandom(genet_mac, ETHER_ADDR_LEN);
	genet_mac[0] = (genet_mac[0] & 0xfe) | 0x02;    /* unicast, locally administered */
	return "random";
}

/* ---- attach ---- */

static void
genet_umac_init(void)
{
	gw(SYS_PORT_CTRL, PORT_MODE_EXT_GPHY);
	uint32_t f = gr(SYS_RBUF_FLUSH_CTRL);
	gw(SYS_RBUF_FLUSH_CTRL, f | 2);
	delay(10);
	gw(SYS_RBUF_FLUSH_CTRL, f & ~2u);
	delay(10);
	gw(SYS_RBUF_FLUSH_CTRL, 0);
	delay(10);
	gw(UMAC_CMD, 0);
	/* soft reset with the (RG)MII loopback on, which keeps a stable RX clock through it */
	gw(UMAC_CMD, CMD_SW_RESET | CMD_LCL_LOOP_EN);
	delay(2);
	gw(UMAC_CMD, 0);
	gw(UMAC_MIB_CTRL, MIB_RESET_RX | MIB_RESET_TX | MIB_RESET_RUNT);
	gw(UMAC_MIB_CTRL, 0);
	gw(UMAC_MAX_FRAME_LEN, GENET_MAX_FRAME);
	gw(RBUF_CTRL, (gr(RBUF_CTRL) & ~RBUF_64B_EN) | RBUF_ALIGN_2B);
	gw(RBUF_TBUF_SIZE_CTRL, 1);
	/* polled: everything masked, nothing pending */
	gw(INTRL2_0 + INTRL2_CPU_MASK_SET, ~0u);
	gw(INTRL2_0 + INTRL2_CPU_CLEAR, ~0u);
	gw(INTRL2_1 + INTRL2_CPU_MASK_SET, ~0u);
	gw(INTRL2_1 + INTRL2_CPU_CLEAR, ~0u);
	gw(UMAC_MAC0, (uint32_t)genet_mac[0] << 24 | (uint32_t)genet_mac[1] << 16 | (uint32_t)genet_mac[2] << 8 | genet_mac[3]);
	gw(UMAC_MAC1, (uint32_t)genet_mac[4] << 8 | genet_mac[5]);
	/* RGMII to the external PHY; link and speed come later */
	uint32_t oob = gr(EXT_RGMII_OOB_CTRL) & ~(OOB_DISABLE | ID_MODE_DIS | RGMII_LINK);
	gw(EXT_RGMII_OOB_CTRL, oob | RGMII_MODE_EN | (genet_rgmii ? ID_MODE_DIS : 0));
}

void bcm_genet_init(void);

void
bcm_genet_init(void)
{
	uint32_t enabled = 1;
	uint64_t phys = 0xFD580000ULL;

	(void)PE_parse_boot_argn("genet", &enabled, sizeof(enabled));
	(void)PE_parse_boot_argn("genet_base", &phys, sizeof(phys));
	(void)PE_parse_boot_argn("genet_poll_us", &genet_poll_us, sizeof(genet_poll_us));
	(void)PE_parse_boot_argn("genet_trace", &genet_trace, sizeof(genet_trace));
	(void)PE_parse_boot_argn("genet_phy", &genet_phy_addr, sizeof(genet_phy_addr));
	(void)PE_parse_boot_argn("genet_rgmii", &genet_rgmii, sizeof(genet_rgmii));
	(void)PE_parse_boot_argn("genet_speed", &genet_speed, sizeof(genet_speed));
	(void)PE_parse_boot_argn("genet_nosync", &genet_nosync, sizeof(genet_nosync));
	if (genet_poll_us < 100) {
		genet_poll_us = 1000;
	}
	if (!enabled) {
		return;
	}
	gbase = ml_io_map((vm_offset_t)phys, 0x10000);
	if (!gbase) {
		return;
	}
	uint32_t rev = gr(SYS_REV_CTRL);
	if (((rev >> 24) & 0x0f) != 6) {
		/* not GENET v5 (QEMU's virtio-net slot is here unless RPX_GENET=1): nothing to say */
		if (rev != 0x74726976) {         /* "virt" */
			printf("genet: no GENET v5 at 0x%llx (SYS_REV_CTRL %08x)\n", phys, rev);
		}
		return;
	}
	const char *mac_from = genet_choose_mac();
	genet_umac_init();
	genet_dma_stop();
	genet_rings_init();
	if (!phy_init()) {
		return;
	}

	struct ifnet_init_eparams init;
	bzero(&init, sizeof(init));
	init.ver = IFNET_INIT_CURRENT_VERSION;
	init.len = sizeof(init);
	init.flags = IFNET_INIT_LEGACY | IFNET_INIT_NX_NOAUTO;
	init.output = genet_output;
	init.uniqueid = "bcm_genet0";
	init.uniqueid_len = sizeof("bcm_genet0") - 1;
	init.name = "en";
	init.unit = 0;
	init.family = IFNET_FAMILY_ETHERNET;
	init.type = IFT_ETHER;
	init.demux = ether_demux;
	init.add_proto = ether_add_proto;
	init.del_proto = ether_del_proto;
	init.check_multi = ether_check_multi;
	init.framer_extended = ether_frameout_extended;
	init.ioctl = genet_ioctl;
	init.detach = genet_detach;
	init.broadcast_addr = etherbroadcastaddr;
	init.broadcast_len = ETHER_ADDR_LEN;
	if (ifnet_allocate_extended(&init, &genet_ifp) != 0) {
		printf("genet: ifnet_allocate failed\n");
		return;
	}
	ifnet_set_offload(genet_ifp, 0);
	ifnet_set_mtu(genet_ifp, ETHERMTU);
	ifnet_set_hdrlen(genet_ifp, ETHER_HDR_LEN);
	ifnet_set_flags(genet_ifp, IFF_BROADCAST | IFF_SIMPLEX | IFF_MULTICAST, 0xffff);
	ifnet_set_baudrate(genet_ifp, 1000000000ULL);
	struct sockaddr_dl sdl;
	bzero(&sdl, sizeof(sdl));
	sdl.sdl_len = sizeof(sdl);
	sdl.sdl_family = AF_LINK;
	sdl.sdl_type = IFT_ETHER;
	sdl.sdl_alen = ETHER_ADDR_LEN;
	memcpy(LLADDR(&sdl), genet_mac, ETHER_ADDR_LEN);
	if (ifnet_attach(genet_ifp, &sdl) != 0) {
		printf("genet: ifnet_attach failed\n");
		ifnet_release(genet_ifp);
		genet_ifp = NULL;
		return;
	}
	uint8_t ll[ETHER_ADDR_LEN];
	if (ifnet_lladdr_copy_bytes(genet_ifp, ll, sizeof(ll)) != 0 || memcmp(ll, genet_mac, sizeof(ll)) != 0) {
		errno_t e = ifnet_set_lladdr(genet_ifp, genet_mac, ETHER_ADDR_LEN);
		printf("genet: link-layer address not taken at attach; ifnet_set_lladdr: %d\n", e);
	}
	bpfattach(genet_ifp, DLT_EN10MB, sizeof(struct ether_header));
	genet_set_rx_mode();
	dhcp_attach(genet_ifp, genet_mac, genet_xmit_raw);
	(void)MiniIONetworkInterfacePublish("en", 0, genet_mac, "Broadcom", "GENET v5");

	thread_t thread;
	if (kernel_thread_start(genet_thread, NULL, &thread) == KERN_SUCCESS) {
		thread_deallocate(thread);
	}
	uint32_t nettest = 0;
	if (PE_parse_boot_argn("nettest", &nettest, sizeof(nettest)) && nettest &&
	    kernel_thread_start(genet_nettest_thread, NULL, &thread) == KERN_SUCCESS) {
		thread_deallocate(thread);
	}
	printf("genet: en0 on GENET v%u.%u at 0x%llx, %02x:%02x:%02x:%02x:%02x:%02x (%s), polled every %u us\n",
	    ((rev >> 24) & 0xf) == 6 ? 5 : (rev >> 24) & 0xf, (rev >> 16) & 0xf, phys, genet_mac[0], genet_mac[1],
	    genet_mac[2], genet_mac[3], genet_mac[4], genet_mac[5], mac_from, genet_poll_us);
}

#endif /* ARM64_BOARD_CONFIG_BCM2711 */
