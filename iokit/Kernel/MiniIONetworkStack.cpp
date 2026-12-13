/*
 * MiniIONetworkStack: a stand-in for IONetworkStack of Apple's IONetworkingFamily, as seen by
 * configd's interface namer.
 *
 * The real one gives the BSD names (en0, en1, ...) to the IONetworkInterface objects of the
 * drivers, when the interface namer asks. Here interfaces are made with the BSD interface KPI
 * (bsd/dev/board/net.c) and are born with their names, so there is never anything to name.
 * But the namer wants this object all the same: until it has opened it, it does not say in
 * configd's store that the registry has gone quiet (the key Plugin:InterfaceNamer, "*QUIET*"),
 * and gives up only after five minutes ("*TIMEOUT*"). SystemConfiguration's
 * SCNetworkInterfaceCopyAll() waits for one of the two, and with it whoever asks for the list of
 * interfaces: wifid as soon as it has a device, and behind wifid SpringBoard.
 *
 * So: the service, a user client that can be opened, and a refusal of the naming request.
 *
 * Below it, MiniIONetworkInterfacePublish: the registry entries of an Ethernet interface, for the
 * drivers to describe their en0 to SystemConfiguration (and so to Settings).
 */

#include <IOKit/IOLib.h>
#include <IOKit/IOBSD.h>
#include <IOKit/IOKitKeys.h>
#include <IOKit/IOService.h>
#include <IOKit/IOUserClient.h>
#include <sys/systm.h>
#include <sys/proc.h>

#include "MiniDrivers.h"

class IONetworkStack : public IOService
{
	OSDeclareDefaultStructors(IONetworkStack);

public:
	virtual bool start(IOService * provider) APPLE_KEXT_OVERRIDE;
};

OSDefineMetaClassAndStructors(IONetworkStack, IOService);

bool
IONetworkStack::start(IOService * provider)
{
	if (!IOService::start(provider)) {
		return false;
	}
	setProperty(kIOUserClientClassKey, "IONetworkStackUserClient");
	setName("IONetworkStack");
	registerService();
	return true;
}

class IONetworkStackUserClient : public IOUserClient
{
	OSDeclareDefaultStructors(IONetworkStackUserClient);

public:
	virtual bool start(IOService * provider) APPLE_KEXT_OVERRIDE;
	virtual IOReturn clientClose(void) APPLE_KEXT_OVERRIDE;
	virtual IOReturn setProperties(OSObject * properties) APPLE_KEXT_OVERRIDE;
};

OSDefineMetaClassAndStructors(IONetworkStackUserClient, IOUserClient);

bool
IONetworkStackUserClient::start(IOService * provider)
{
	static unsigned said;
	char who[32] = "?";

	if (!IOUserClient::start(provider)) {
		return false;
	}
	/* whether the registry is quiet at this moment is what the namer goes on to ask (said the first times only: any
	 * program may open it, as often as it likes, and each open would be a line of the log) */
	if (said++ < 8) {
		proc_selfname(who, sizeof(who));
		IOLog("MiniIONetworkStack: opened by %s; the registry's busy state is %u\n", who,
		    (unsigned) IOService::getServiceRoot()->getBusyState());
	}
	return true;
}

IOReturn
IONetworkStackUserClient::clientClose(void)
{
	if (!isInactive()) {
		terminate();
	}
	return kIOReturnSuccess;
}

/* "Name this interface" (a dictionary: IONetworkStackUserCommand, IOPathMatch, IOInterfaceUnit). */
IOReturn
IONetworkStackUserClient::setProperties(OSObject * properties)
{
	static unsigned said;

	if (said++ < 4) {
		IOLog("MiniIONetworkStack: asked to name an interface: there are none of that kind\n");
	}
	return kIOReturnUnsupported;
}

/* * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * */

void
MiniIONetworkStackStart(void)
{
	/* where the real one is: IOService:/IOResources/IONetworkStack */
	IOService * resources = IOService::getResourceService();
	IONetworkStack * stack = OSTypeAlloc(IONetworkStack);

	if (resources == NULL || stack == NULL || !stack->init() || !stack->attach(resources)) {
		OSSafeReleaseNULL(stack);
		IOLog("MiniIONetworkStack: cannot create the service\n");
		return;
	}
	if (!stack->start(resources)) {
		stack->detach(resources);
	}
	stack->release();
}

/* * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * */

/*
 * An Ethernet interface as IONetworkingFamily would show it in the registry: an IOEthernetController
 * with the station address (IOMACAddress), and under it an IOEthernetInterface with the BSD name.
 *
 * The drivers here attach their interfaces with the BSD interface KPI, so without these the registry
 * has none, and SystemConfiguration, which builds its interface list from IONetworkInterface objects
 * (SCNetworkInterfaceCopyAll, configd's interface namer), knows of no en0: configd makes no service
 * for it, IPConfiguration leaves it alone, and Settings' Network page (TVServices' TVSEthernetInterface,
 * which reads the services of the current set in preferences.plist and the interface's hardware
 * address, SCNetworkInterfaceGetHardwareAddressString) has nothing to show.
 *
 * What SystemConfiguration reads (processNetworkInterface in SCNetworkInterface.c): from the interface,
 * IOInterfaceType (IFT_ETHER), BSD Name, IOInterfaceUnit, IOInterfaceNamePrefix, IOBuiltin and
 * IOPrimaryInterface; from its parent, the controller, IOMACAddress; and the controller's parent, the
 * "bus", must be there. An interface with a unit is one the namer has nothing to do for: it is entered
 * in NetworkInterfaces.plist as it is. These objects are only a description: no user client, nothing
 * that sends or receives.
 */

class IONetworkController : public IOService
{
	OSDeclareDefaultStructors(IONetworkController);
};
OSDefineMetaClassAndStructors(IONetworkController, IOService);

class IOEthernetController : public IONetworkController
{
	OSDeclareDefaultStructors(IOEthernetController);
};
OSDefineMetaClassAndStructors(IOEthernetController, IONetworkController);

class IONetworkInterface : public IOService
{
	OSDeclareDefaultStructors(IONetworkInterface);
};
OSDefineMetaClassAndStructors(IONetworkInterface, IOService);

class IOEthernetInterface : public IONetworkInterface
{
	OSDeclareDefaultStructors(IOEthernetInterface);
};
OSDefineMetaClassAndStructors(IOEthernetInterface, IONetworkInterface);

static void
setNumber(IOService * service, const char * key, unsigned long long value, unsigned bits)
{
	OSNumber * number = OSNumber::withNumber(value, bits);

	if (number != NULL) {
		service->setProperty(key, number);
		number->release();
	}
}

/*
 * For a driver (bsd/dev/arm/bcm_genet.c), after ifnet_attach: name ("en"), unit, the station address, and
 * the controller's vendor and model. Called once per interface; true when the objects are registered.
 */
extern "C" bool
MiniIONetworkInterfacePublish(const char * prefix, unsigned unit, const uint8_t mac[6], const char * vendor,
    const char * model)
{
	IOService * resources = IOService::getResourceService();
	IOEthernetController * controller = OSTypeAlloc(IOEthernetController);
	IOEthernetInterface * interface = OSTypeAlloc(IOEthernetInterface);
	char bsdName[16];
	bool ok = false;

	snprintf(bsdName, sizeof(bsdName), "%s%u", prefix, unit);
	if (resources == NULL || controller == NULL || interface == NULL || !controller->init() || !interface->init()) {
		goto done;
	}
	/* the controller, where the real one is a child of its bus (here IOResources, as IONetworkStack) */
	controller->setName("ethernet");
	controller->setProperty("IOMACAddress", (void *) mac, 6);
	controller->setProperty("IOVendor", vendor);
	controller->setProperty("IOModel", model);
	setNumber(controller, "IOMaxPacketSize", 1518, 32);
	setNumber(controller, "IOMinPacketSize", 64, 32);
	if (!controller->attach(resources)) {
		goto done;
	}
	/* the interface, born named: IONetworkInterface's properties, as the family sets them */
	interface->setName(bsdName);
	interface->setProperty(kIOBSDNameKey, bsdName);
	interface->setProperty("IOInterfaceName", bsdName);
	interface->setProperty("IOInterfaceNamePrefix", prefix);
	setNumber(interface, "IOInterfaceUnit", unit, 32);
	setNumber(interface, "IOInterfaceType", 6 /* IFT_ETHER */, 8);
	setNumber(interface, "IOMaxTransferUnit", 1500, 32);
	setNumber(interface, "IOMediaAddressLength", 6, 8);
	setNumber(interface, "IOMediaHeaderLength", 14, 8);
	setNumber(interface, "IOInterfaceFlags", 0x8863, 16);   /* UP|BROADCAST|RUNNING|SIMPLEX|MULTICAST */
	interface->setProperty("IOBuiltin", unit == 0);
	interface->setProperty("IOPrimaryInterface", unit == 0);
	interface->setProperty("IOLocation", "");
	if (!interface->attach(controller)) {
		controller->detach(resources);
		goto done;
	}
	controller->registerService();
	interface->registerService();
	ok = true;
	IOLog("MiniIONetworkStack: %s in the registry, under an IOEthernetController with %02x:%02x:%02x:%02x:%02x:%02x\n",
	    bsdName, mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
done:
	OSSafeReleaseNULL(interface);
	OSSafeReleaseNULL(controller);
	if (!ok) {
		IOLog("MiniIONetworkStack: cannot publish %s\n", bsdName);
	}
	return ok;
}
