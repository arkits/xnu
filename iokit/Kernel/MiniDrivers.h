/*
 * Stand-ins for Apple's closed kernel extensions: just enough of each for the stock Darwin
 * user space to work on a machine without Apple hardware. The platform expert
 * (GenericARMPE) starts them once the registry is up.
 *
 *   MiniIOSurface.cpp              IOSurface: pixel buffers shared between processes
 *   MiniIOMobileFramebuffer.cpp    IOMobileFramebuffer: the display (the boot framebuffer)
 *   MiniAppleKeyStore.cpp          AppleKeyStore: the keybag of a device without a passcode
 *   MiniIONetworkStack.cpp         IONetworkStack: what configd's interface namer waits for; and the
 *                                  IOEthernetController/IOEthernetInterface entries of a driver's en0
 *   MiniIOReport.cpp               IOReportHub: what libIOReport reads the drivers' reports through
 *   MiniV3D.cpp                    the Raspberry Pi 4's GPU (V3D 4.2): so far its first steps, reported on the console
 *   MiniHEVC.cpp                   the Raspberry Pi 4's HEVC decoder
 */
#ifndef _IOKIT_MINIDRIVERS_H
#define _IOKIT_MINIDRIVERS_H

#include <IOKit/IOService.h>

void MiniIOSurfaceStart(IOService * provider);
void MiniIOMobileFramebufferStart(IOService * provider);
void MiniAppleKeyStoreStart(void);
void MiniIONetworkStackStart(void);
void MiniFairPlayStart(void);
void MiniIOHIDResourceStart(void);
void MiniIOReportStart(void);
void MiniV3DStart(void);
void MiniHEVCStart(void);

#endif /* _IOKIT_MINIDRIVERS_H */
