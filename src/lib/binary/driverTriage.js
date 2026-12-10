// Kernel driver triage (defensive, static, descriptive).
//
// Answers the first questions a blue-team analyst has about a .sys file found on
// a host: is it really a kernel driver, who signed it, which driver model does it
// use, which kernel capabilities do its imports give it, which device names does
// it expose to user mode and with what access control, and do its executable
// sections contain privileged-instruction bytes. Findings describe combinations
// of facts (for example physical memory mapping plus a device object without a
// restrictive security descriptor) in plain language. Nothing here exercises,
// loads or emulates the driver, and no exploitation guidance is produced.
//
// Function prototypes come from the Baysec WinAPI dataset (lazy static packs, see
// src/lib/winapi/winapiData.js). Nothing derived from the analysed file leaves the
// browser.

import { parsePE, computeImphash } from './peParser.js';
import { analyzePEDeep } from './peDeep.js';
import { parseAuthenticode, allSignatures } from './authenticode.js';
import { toBytes, sha256Hex } from './binUtils.js';
import { lookupFunction, formatPrototype } from '../winapi/winapiData.js';
import { guardOps } from '../docs/triageUtils.js';

// ---------------------------------------------------------------------------
// Module tables
// ---------------------------------------------------------------------------

// Kernel images and kernel-mode libraries a driver may import from. Any import
// whose name ends in ".sys" is kernel mode as well.
const KERNEL_CORE = new Set([
  'ntoskrnl.exe', 'ntkrnlpa.exe', 'ntkrnlmp.exe', 'ntkrpamp.exe', 'ntkrla57.exe',
  'hal.dll', 'halmacpi.dll', 'halacpi.dll', 'halaacpi.dll', 'halapic.dll', 'halmps.dll', 'halextintcpsepi.dll',
  'bootvid.dll', 'kdcom.dll', 'kd.dll', 'kdnet.dll', 'ci.dll', 'pshed.dll', 'clfs.dll', 'mcupdate_genuineintel.dll', 'mcupdate_authenticamd.dll',
]);
const KERNEL_IMAGES = new Set(['ntoskrnl.exe', 'ntkrnlpa.exe', 'ntkrnlmp.exe', 'ntkrpamp.exe', 'ntkrla57.exe']);

function isKernelModule(dll) {
  const d = String(dll || '').toLowerCase();
  return KERNEL_CORE.has(d) || d.endsWith('.sys') || /^hal\w*\.dll$/.test(d);
}

// Driver model by imported framework / port module (module names, not functions).
const MODEL_BY_MODULE = {
  'wdfldr.sys': { id: 'kmdf', name: 'KMDF (Kernel-Mode Driver Framework)', note: 'Framework calls go through a function table, not imports, so the import list under-reports what the driver does.' },
  'fltmgr.sys': { id: 'fltmgr', name: 'Filter Manager client', note: '' },
  'ndis.sys': { id: 'ndis', name: 'NDIS (network driver interface)', note: '' },
  'fwpkclnt.sys': { id: 'wfp', name: 'WFP (Windows Filtering Platform) kernel client', note: '' },
  'netio.sys': { id: 'wsk', name: 'WSK / NETIO (Winsock Kernel client)', note: '' },
  'tdi.sys': { id: 'tdi', name: 'TDI client (legacy transport interface)', note: '' },
  'win32k.sys': { id: 'display', name: 'Display / win32k (graphics subsystem)', note: '' },
  'win32kbase.sys': { id: 'display', name: 'Display / win32k (graphics subsystem)', note: '' },
  'win32kfull.sys': { id: 'display', name: 'Display / win32k (graphics subsystem)', note: '' },
  'dxgkrnl.sys': { id: 'display', name: 'Display miniport (WDDM)', note: '' },
  'videoprt.sys': { id: 'display', name: 'Video port (XDDM display miniport)', note: '' },
  'watchdog.sys': { id: 'display', name: 'Display (watchdog)', note: '' },
  'storport.sys': { id: 'storage', name: 'Storage miniport (Storport)', note: '' },
  'scsiport.sys': { id: 'storage', name: 'Storage miniport (SCSI port)', note: '' },
  'ataport.sys': { id: 'storage', name: 'Storage miniport (ATA port)', note: '' },
  'classpnp.sys': { id: 'storage', name: 'Storage class driver', note: '' },
  'ks.sys': { id: 'ks', name: 'Kernel streaming', note: '' },
  'portcls.sys': { id: 'audio', name: 'Audio port class', note: '' },
  'hidclass.sys': { id: 'hid', name: 'HID minidriver', note: '' },
  'usbd.sys': { id: 'usb', name: 'USB client driver', note: '' },
  'cng.sys': { id: 'cng', name: 'Kernel cryptography (CNG) consumer', note: '' },
  'ksecdd.sys': { id: 'ksecdd', name: 'Kernel security support provider consumer', note: '' },
  'clfs.sys': { id: 'clfs', name: 'Common Log File System client', note: '' },
};

// Capability groups. Every function name listed here exists in the Baysec WinAPI
// dataset (checked by tests/driverTriage.test.mjs via loadExports()), except the
// names in DATASET_EXCEPTIONS below. Some Zw* routines are listed in the dataset
// only under ntdll.dll; their prototypes are identical to the kernel exports.
export const CAPABILITY_GROUPS = [
  {
    id: 'physical_memory',
    title: 'Physical memory mapping',
    gives: 'Read or write access to physical memory, i.e. to any page of the machine regardless of which process or the kernel owns it.',
    funcs: {
      MmMapIoSpace: 'maps a physical address range into kernel virtual address space',
      MmMapIoSpaceEx: 'maps a physical address range with an explicit page protection',
      MmUnmapIoSpace: 'unmaps a range mapped with MmMapIoSpace (pairs with it)',
      MmGetPhysicalAddress: 'translates a virtual address to its physical address',
      MmGetVirtualForPhysical: 'translates a physical address back to a kernel virtual address',
      MmGetPhysicalMemoryRanges: 'enumerates the physical RAM ranges of the machine',
      MmGetPhysicalMemoryRangesEx: 'enumerates the physical RAM ranges of the machine',
      MmGetPhysicalMemoryRangesEx2: 'enumerates the physical RAM ranges of the machine',
      MmCopyMemory: 'copies from a physical or virtual address chosen by the caller',
      MmAllocateMdlForIoSpace: 'builds an MDL describing physical I/O space',
      HalTranslateBusAddress: 'translates a bus-relative address to a physical address',
      NdisMMapIoSpace: 'NDIS wrapper that maps physical device memory',
    },
    // These count as physical memory access only when the file also names the
    // physical memory section object; otherwise they are ordinary section mapping.
    conditional: {
      pattern: /\\Device\\PhysicalMemory/i,
      funcs: {
        ZwOpenSection: 'opens a section object (here: the \\Device\\PhysicalMemory name is present in the file)',
        ZwMapViewOfSection: 'maps a view of a section (with \\Device\\PhysicalMemory: a view of physical memory)',
        ZwUnmapViewOfSection: 'unmaps a section view',
      },
    },
  },
  {
    id: 'hardware_io',
    title: 'MSR, port I/O and bus configuration access',
    gives: 'Access to hardware below the operating system: I/O ports, PCI configuration space and per-processor state. Model-specific register and port instructions are not imports; see the privileged-instruction scan.',
    funcs: {
      HalGetBusData: 'reads bus configuration data (for example PCI configuration space)',
      HalGetBusDataByOffset: 'reads bus configuration data at an offset (PCI configuration space)',
      HalSetBusData: 'writes bus configuration data (PCI configuration space)',
      HalSetBusDataByOffset: 'writes bus configuration data at an offset (PCI configuration space)',
      NdisMRegisterIoPortRange: 'claims an I/O port range for port access',
      READ_PORT_UCHAR: 'reads a byte from an I/O port (HAL export on x86)',
      READ_PORT_USHORT: 'reads a word from an I/O port (HAL export on x86)',
      READ_PORT_ULONG: 'reads a dword from an I/O port (HAL export on x86)',
      WRITE_PORT_UCHAR: 'writes a byte to an I/O port (HAL export on x86)',
      WRITE_PORT_USHORT: 'writes a word to an I/O port (HAL export on x86)',
      WRITE_PORT_ULONG: 'writes a dword to an I/O port (HAL export on x86)',
      KeSetSystemAffinityThread: 'pins the thread to chosen processors (used to apply per-CPU register changes; also common in benign drivers)',
      KeSetSystemAffinityThreadEx: 'pins the thread to chosen processors',
      KeIpiGenericCall: 'runs a routine on every processor at IPI level',
    },
  },
  {
    id: 'process_thread',
    title: 'Process and thread access',
    gives: 'Opening, inspecting, attaching to or terminating arbitrary processes and threads from kernel mode, where user-mode access checks do not apply to kernel handles.',
    funcs: {
      PsLookupProcessByProcessId: 'gets the process object for any process ID',
      PsLookupThreadByThreadId: 'gets the thread object for any thread ID',
      ZwOpenProcess: 'opens a handle to a process (a kernel handle bypasses the caller access check)',
      ZwOpenThread: 'opens a handle to a thread',
      ObOpenObjectByPointer: 'creates a handle from an object pointer (process, thread, token or device)',
      ObReferenceObjectByHandle: 'resolves a handle to an object pointer',
      KeStackAttachProcess: 'switches the current thread into another process address space',
      KeUnstackDetachProcess: 'returns from KeStackAttachProcess',
      KeAttachProcess: 'switches the current thread into another process address space (older API)',
      ZwTerminateProcess: 'terminates a process',
      ZwSetInformationProcess: 'changes process properties (with the access-token class it replaces the process token)',
      ZwQueryInformationProcess: 'queries process properties',
      ZwAllocateVirtualMemory: 'allocates memory, in another process when given its handle',
      SeLocateProcessImageName: 'gets the image path of a process',
      PsGetProcessImageFileName: 'gets the short image name of a process (undocumented)',
      PsInitialSystemProcess: 'pointer to the System process object (data export)',
      PsGetProcessPeb: 'gets the user-mode PEB of a process (undocumented)',
      PsProcessType: 'process object type (data export, used with ObOpenObjectByPointer)',
      KeInitializeApc: 'initialises an APC object (undocumented)',
      KeInsertQueueApc: 'queues an APC to a thread (undocumented)',
    },
  },
  {
    id: 'token',
    title: 'Token and privilege manipulation',
    gives: 'Reading, duplicating or replacing security tokens, which decide the identity and privileges a process runs with.',
    funcs: {
      PsReferencePrimaryToken: 'gets the primary token of a process',
      PsDereferencePrimaryToken: 'releases a token reference',
      PsReferenceImpersonationToken: 'gets the impersonation token of a thread',
      PsImpersonateClient: 'makes a thread impersonate a token',
      PsAssignImpersonationToken: 'assigns an impersonation token to a thread',
      PsRevertToSelf: 'ends impersonation',
      ZwOpenProcessToken: 'opens the token of a process',
      ZwOpenProcessTokenEx: 'opens the token of a process',
      ZwOpenThreadTokenEx: 'opens the token of a thread',
      ZwDuplicateToken: 'duplicates a token',
      ZwSetInformationToken: 'changes token properties',
      ZwAdjustPrivilegesToken: 'enables or disables token privileges',
      SeQueryInformationToken: 'queries token properties',
      SeFilterToken: 'creates a restricted copy of a token',
    },
  },
  {
    id: 'callback_register',
    title: 'Kernel callback registration',
    gives: 'Notification of, or veto over, system events: process, thread and image creation, handle opens, registry and file operations. Security products rely on these; rootkits use them to hide or protect themselves.',
    funcs: {
      PsSetCreateProcessNotifyRoutine: 'process creation and exit callback (the same routine also removes it)',
      PsSetCreateProcessNotifyRoutineEx: 'process creation callback that can block creation (also removes it)',
      PsSetCreateProcessNotifyRoutineEx2: 'process creation callback, extended (also removes it)',
      PsSetCreateThreadNotifyRoutine: 'thread creation and exit callback',
      PsSetCreateThreadNotifyRoutineEx: 'thread creation callback, extended',
      PsSetLoadImageNotifyRoutine: 'image (EXE, DLL, driver) load callback',
      PsSetLoadImageNotifyRoutineEx: 'image load callback, extended',
      ObRegisterCallbacks: 'object callbacks on process, thread and desktop handle opens (can strip access rights)',
      CmRegisterCallback: 'registry operation callback',
      CmRegisterCallbackEx: 'registry operation callback (altitude-ordered)',
      FltRegisterFilter: 'registers a file system minifilter',
      FltStartFiltering: 'starts minifilter I/O filtering',
      KeRegisterBugCheckCallback: 'bug check (crash) callback',
      KeRegisterNmiCallback: 'non-maskable interrupt callback',
      ExRegisterCallback: 'callback on a named executive callback object',
      IoRegisterShutdownNotification: 'system shutdown notification',
      IoRegisterFsRegistrationChange: 'file system registration notification (legacy file system filters use it)',
      IoRegisterPlugPlayNotification: 'plug and play notification',
      IoRegisterBootDriverCallback: 'boot driver load callback (early launch anti-malware drivers use it)',
      SeRegisterImageVerificationCallback: 'image verification callback',
      SeRegisterLogonSessionTerminatedRoutine: 'logon session termination callback',
    },
  },
  {
    id: 'callback_remove',
    title: 'Kernel callback removal',
    gives: 'Removal of callbacks. Normal when a driver unregisters its own callbacks on unload; notable when the matching registration routine is not imported.',
    funcs: {
      PsRemoveCreateThreadNotifyRoutine: 'removes a thread creation callback',
      PsRemoveLoadImageNotifyRoutine: 'removes an image load callback',
      ObUnRegisterCallbacks: 'removes object callbacks',
      CmUnRegisterCallback: 'removes a registry callback',
      FltUnregisterFilter: 'unregisters a minifilter',
      KeDeregisterBugCheckCallback: 'removes a bug check callback',
      KeDeregisterNmiCallback: 'removes an NMI callback',
      ExUnregisterCallback: 'removes a callback from a callback object',
      IoUnregisterShutdownNotification: 'removes a shutdown notification',
      IoUnregisterFsRegistrationChange: 'removes a file system registration notification',
      IoUnregisterPlugPlayNotification: 'removes a plug and play notification',
      IoUnregisterPlugPlayNotificationEx: 'removes a plug and play notification',
      IoUnregisterBootDriverCallback: 'removes a boot driver callback',
      SeUnregisterImageVerificationCallback: 'removes an image verification callback',
      SeUnregisterLogonSessionTerminatedRoutine: 'removes a logon session callback',
    },
  },
  {
    id: 'introspection',
    title: 'Inventory of other drivers and kernel structures',
    gives: 'Looking at other drivers, their filters and device stacks, or at internal kernel tables. Needed by some diagnostic and security tools; also the first step of tampering with security products.',
    funcs: {
      IoEnumerateRegisteredFiltersList: 'lists registered legacy file system filter drivers',
      FltEnumerateFilters: 'lists all registered minifilters',
      FltEnumerateInstances: 'lists minifilter instances',
      FltGetFilterInformation: 'reads information about a minifilter (name, altitude)',
      IoEnumerateDeviceObjectList: 'lists the device objects of a driver',
      IoGetDeviceObjectPointer: 'gets the device object behind a device name',
      IoGetAttachedDeviceReference: 'gets the top device of a device stack',
      IoGetLowerDeviceObject: 'gets the next lower device in a stack',
      ZwQuerySystemInformation: 'system information queries (for example the list of loaded kernel modules)',
      MmGetSystemRoutineAddress: 'resolves kernel routines by name at run time, so the import table is not the full list of routines used',
      MmIsAddressValid: 'tests whether a kernel address is currently mapped (probing arbitrary addresses)',
      ZwLoadDriver: 'loads another driver',
      ZwUnloadDriver: 'unloads a driver',
      KdDisableDebugger: 'disables the kernel debugger',
      KdChangeOption: 'changes kernel debugger options',
      KeServiceDescriptorTable: 'the system service dispatch table (data export, x86 only); referenced by code that hooks system calls',
      ObReferenceObjectByName: 'gets an object by name, for example another driver object (undocumented)',
      PsLoadedModuleList: 'head of the loaded kernel module list (data export, undocumented)',
      HalDispatchTable: 'HAL dispatch table (data export); writable function pointers in it are a known target',
    },
  },
  {
    id: 'device_stack',
    title: 'Attaching to other device stacks (filter drivers)',
    gives: 'Sitting on top of another device (keyboard, disk, volume, network) to see or change every request that goes to it.',
    funcs: {
      IoAttachDevice: 'attaches to a named device',
      IoAttachDeviceToDeviceStack: 'attaches to the top of a device stack',
      IoAttachDeviceToDeviceStackSafe: 'attaches to the top of a device stack',
      IoAttachDeviceByPointer: 'attaches to a device by pointer',
      IoGetAttachedDevice: 'gets the top device of a stack',
    },
  },
  {
    id: 'cross_process_memory',
    title: 'Memory copy across processes',
    gives: 'Reading or writing the memory of other processes, including protected ones, from kernel mode.',
    funcs: {
      MmCopyVirtualMemory: 'copies memory between two processes (undocumented)',
      MmProbeAndLockProcessPages: 'locks pages of another process for access',
      ZwReadVirtualMemory: 'reads memory of a process by handle',
      ZwWriteVirtualMemory: 'writes memory of a process by handle',
      ZwQueryVirtualMemory: 'queries the memory layout of a process',
    },
  },
  {
    id: 'mdl',
    title: 'MDL and buffer mapping (common, context only)',
    gives: 'Locking and mapping memory buffers. Present in most drivers that exchange data with user mode; shown for context, not a finding on its own.',
    funcs: {
      IoAllocateMdl: 'allocates a memory descriptor list',
      MmProbeAndLockPages: 'locks the pages an MDL describes',
      MmMapLockedPagesSpecifyCache: 'maps locked pages into kernel or user space',
      MmMapLockedPages: 'maps locked pages (older API)',
      MmBuildMdlForNonPagedPool: 'describes non-paged pool memory with an MDL',
      MmUnmapLockedPages: 'unmaps locked pages',
      MmAllocateContiguousMemory: 'allocates physically contiguous memory',
      MmAllocateContiguousMemorySpecifyCache: 'allocates physically contiguous memory',
    },
  },
  {
    id: 'file',
    title: 'File access from kernel mode',
    gives: 'Creating, reading, writing or deleting files below the file system access checks user-mode tools see.',
    funcs: {
      ZwCreateFile: 'opens or creates a file', ZwOpenFile: 'opens a file', ZwReadFile: 'reads a file',
      ZwWriteFile: 'writes a file', ZwDeleteFile: 'deletes a file', ZwSetInformationFile: 'changes file properties (rename, delete-on-close)',
      ZwQueryInformationFile: 'queries file properties', ZwQueryDirectoryFile: 'lists a directory',
      IoCreateFile: 'opens or creates a file', IoCreateFileEx: 'opens or creates a file',
      IoCreateFileSpecifyDeviceObjectHint: 'opens a file directly at a chosen device in a stack (skips filters above it)',
      FltCreateFile: 'minifilter file open', FltCreateFileEx: 'minifilter file open', FltReadFile: 'minifilter file read', FltWriteFile: 'minifilter file write',
      NdisOpenFile: 'NDIS file open', NdisMapFile: 'NDIS file mapping',
    },
  },
  {
    id: 'registry',
    title: 'Registry access from kernel mode',
    gives: 'Reading and changing registry keys and values, including hives loaded or saved by the driver.',
    funcs: {
      ZwCreateKey: 'opens or creates a key', ZwOpenKey: 'opens a key', ZwSetValueKey: 'writes a value',
      ZwQueryValueKey: 'reads a value', ZwDeleteKey: 'deletes a key', ZwDeleteValueKey: 'deletes a value',
      ZwEnumerateKey: 'enumerates subkeys', ZwEnumerateValueKey: 'enumerates values',
      ZwLoadKey: 'loads a hive file', ZwUnloadKey: 'unloads a hive', ZwSaveKey: 'saves a key to a file', ZwRestoreKey: 'restores a key from a file',
      RtlWriteRegistryValue: 'writes a value', RtlQueryRegistryValues: 'reads values', RtlDeleteRegistryValue: 'deletes a value',
    },
  },
  {
    id: 'network',
    title: 'Network',
    gives: 'Kernel-mode networking: sockets (WSK), legacy transports (TDI), NDIS miniport, protocol and filter drivers, and WFP callouts that inspect, block or inject traffic.',
    modules: ['netio.sys', 'tdi.sys', 'ndis.sys', 'fwpkclnt.sys', 'afd.sys', 'tcpip.sys', 'http.sys'],
    funcs: {
      WskRegister: 'registers as a Winsock Kernel client',
      WskCaptureProviderNPI: 'gets the Winsock Kernel provider interface',
      NdisMRegisterMiniportDriver: 'registers an NDIS miniport (network adapter) driver',
      NdisFRegisterFilterDriver: 'registers an NDIS lightweight filter (sees all packets of an adapter)',
      NdisRegisterProtocolDriver: 'registers an NDIS protocol driver (raw packet send and receive)',
      FwpsCalloutRegister0: 'registers a WFP callout (inspects or modifies traffic)',
      FwpsCalloutRegister1: 'registers a WFP callout',
      FwpsCalloutRegister2: 'registers a WFP callout',
      FwpsCalloutRegister3: 'registers a WFP callout',
      FwpsInjectNetworkSendAsync0: 'injects packets into the send path',
      FwpsInjectNetworkReceiveAsync0: 'injects packets into the receive path',
      FwpsInjectTransportSendAsync0: 'injects transport-layer packets',
      FwpsInjectForwardAsync0: 'injects forwarded packets',
      FwpmBfeStateGet0: 'reads the filtering engine state',
      NdisRegisterTdiCallBack: 'TDI registration callback',
    },
  },
  {
    id: 'device',
    title: 'Device objects and symbolic links',
    gives: 'A named device object, and a symbolic link that lets user-mode programs open it and send I/O control (IOCTL) requests.',
    funcs: {
      IoCreateDevice: 'creates a device object (its security comes from the default or the INF unless one is applied)',
      IoCreateSymbolicLink: 'creates a symbolic link, usually the \\DosDevices name user mode opens',
      IoCreateUnprotectedSymbolicLink: 'creates a symbolic link without the usual protection',
      IoDeleteSymbolicLink: 'deletes a symbolic link',
      IoDeleteDevice: 'deletes a device object',
      IoRegisterDeviceInterface: 'registers a device interface (PnP way to expose a device to user mode)',
      IoSetDeviceInterfaceState: 'enables or disables a device interface',
    },
  },
  {
    id: 'ioctl_security',
    title: 'IOCTL surface and access-control hints',
    gives: 'Signs of how the driver controls who may talk to it: security descriptors applied to the device, privilege checks and user-buffer validation.',
    funcs: {
      ZwSetSecurityObject: 'applies a security descriptor to an object (the static secure-device-creation library uses it)',
      SeSetSecurityDescriptorInfo: 'changes a security descriptor',
      ObGetObjectSecurity: 'reads the security descriptor of an object',
      RtlCreateSecurityDescriptor: 'builds a security descriptor',
      RtlSetDaclSecurityDescriptor: 'sets the DACL of a security descriptor',
      RtlAddAccessAllowedAce: 'adds an allow entry to an ACL',
      RtlAbsoluteToSelfRelativeSD: 'converts a security descriptor',
      SeCaptureSecurityDescriptor: 'captures a security descriptor (used by the secure-device-creation library)',
      ObSetSecurityObjectByPointer: 'applies a security descriptor by object pointer',
      IoDeviceObjectType: 'device object type (data export, used to open the own device and set its descriptor)',
      IoValidateDeviceIoControlAccess: 'checks the caller access rights on an IOCTL',
      SeSinglePrivilegeCheck: 'checks that the caller holds a privilege',
      SePrivilegeCheck: 'checks caller privileges',
      SeAccessCheck: 'performs an access check',
      SeTokenIsAdmin: 'checks for an administrator token',
      ProbeForRead: 'validates a user-mode buffer before reading it',
      ProbeForWrite: 'validates a user-mode buffer before writing it',
      ExGetPreviousMode: 'tells whether the request came from user mode',
      IoIs32bitProcess: 'tells whether the requester is a 32-bit process',
      IoGetRequestorProcess: 'gets the process that issued a request',
      IoGetRequestorProcessId: 'gets the process ID that issued a request',
    },
  },
];

// Names used in the tables that the Baysec WinAPI dataset (2024-08-22) does not
// contain under any module, with the reason they are still listed.
export const DATASET_EXCEPTIONS = {
  READ_PORT_UCHAR: 'HAL export on x86; the dataset hal.dll entry lists 27 routines and omits the port accessors (they are compiler intrinsics on x64).',
  READ_PORT_USHORT: 'HAL export on x86, see READ_PORT_UCHAR.',
  READ_PORT_ULONG: 'HAL export on x86, see READ_PORT_UCHAR.',
  WRITE_PORT_UCHAR: 'HAL export on x86, see READ_PORT_UCHAR.',
  WRITE_PORT_USHORT: 'HAL export on x86, see READ_PORT_UCHAR.',
  WRITE_PORT_ULONG: 'HAL export on x86, see READ_PORT_UCHAR.',
  PsGetProcessImageFileName: 'Undocumented ntoskrnl export, imported by real drivers (seen in the mimidrv sample), absent from the dataset.',
  PsInitialSystemProcess: 'Documented ntoskrnl data export (a variable, not a function), the dataset only lists functions.',
  PsGetProcessPeb: 'Undocumented ntoskrnl export, absent from the dataset.',
  PsProcessType: 'Documented ntoskrnl data export (a variable).',
  KeInitializeApc: 'Undocumented ntoskrnl export, absent from the dataset.',
  KeInsertQueueApc: 'Undocumented ntoskrnl export, absent from the dataset.',
  KeServiceDescriptorTable: 'ntoskrnl data export on x86 (a variable); imported by real drivers (seen in the 32-bit mimidrv sample).',
  ObReferenceObjectByName: 'Undocumented ntoskrnl export, absent from the dataset.',
  PsLoadedModuleList: 'Undocumented ntoskrnl data export (a variable).',
  HalDispatchTable: 'ntoskrnl data export (a variable).',
  MmCopyVirtualMemory: 'Undocumented ntoskrnl export, absent from the dataset.',
  WskRegister: 'Documented netio.sys export; the dataset has no netio.sys module.',
  WskCaptureProviderNPI: 'Documented netio.sys export; the dataset has no netio.sys module.',
  NdisMRegisterMiniportDriver: 'Documented NDIS 6 export; absent from the dataset ndis.sys entry.',
  NdisFRegisterFilterDriver: 'Documented NDIS 6 export; absent from the dataset ndis.sys entry.',
  NdisRegisterProtocolDriver: 'Documented NDIS 6 export; absent from the dataset ndis.sys entry.',
  FwpsCalloutRegister0: 'Documented fwpkclnt.sys export; the dataset fwpkclnt.sys entry has only 3 routines (seen in the WinDivert sample).',
  FwpsCalloutRegister1: 'Documented fwpkclnt.sys export, see FwpsCalloutRegister0.',
  FwpsCalloutRegister2: 'Documented fwpkclnt.sys export, see FwpsCalloutRegister0.',
  FwpsCalloutRegister3: 'Documented fwpkclnt.sys export, see FwpsCalloutRegister0.',
  FwpsInjectNetworkSendAsync0: 'Documented fwpkclnt.sys export, see FwpsCalloutRegister0.',
  FwpsInjectNetworkReceiveAsync0: 'Documented fwpkclnt.sys export, see FwpsCalloutRegister0.',
  FwpsInjectTransportSendAsync0: 'Documented fwpkclnt.sys export, see FwpsCalloutRegister0.',
  FwpsInjectForwardAsync0: 'Documented fwpkclnt.sys export, see FwpsCalloutRegister0.',
  SeCaptureSecurityDescriptor: 'ntoskrnl export used by the static secure-device-creation library (seen in the winpmem sample), absent from the dataset.',
  ObSetSecurityObjectByPointer: 'ntoskrnl export, absent from the dataset.',
  IoDeviceObjectType: 'ntoskrnl data export (a variable, seen in the winpmem sample).',
};

// Callback removal routines and the registration routines that pair with them.
const REMOVE_PAIRS = {
  PsRemoveCreateThreadNotifyRoutine: ['PsSetCreateThreadNotifyRoutine', 'PsSetCreateThreadNotifyRoutineEx'],
  PsRemoveLoadImageNotifyRoutine: ['PsSetLoadImageNotifyRoutine', 'PsSetLoadImageNotifyRoutineEx'],
  ObUnRegisterCallbacks: ['ObRegisterCallbacks'],
  CmUnRegisterCallback: ['CmRegisterCallback', 'CmRegisterCallbackEx'],
  FltUnregisterFilter: ['FltRegisterFilter'],
  KeDeregisterBugCheckCallback: ['KeRegisterBugCheckCallback'],
  KeDeregisterNmiCallback: ['KeRegisterNmiCallback'],
  ExUnregisterCallback: ['ExRegisterCallback'],
  IoUnregisterShutdownNotification: ['IoRegisterShutdownNotification'],
  IoUnregisterFsRegistrationChange: ['IoRegisterFsRegistrationChange'],
  IoUnregisterPlugPlayNotification: ['IoRegisterPlugPlayNotification'],
  IoUnregisterPlugPlayNotificationEx: ['IoRegisterPlugPlayNotification'],
  IoUnregisterBootDriverCallback: ['IoRegisterBootDriverCallback'],
  SeUnregisterImageVerificationCallback: ['SeRegisterImageVerificationCallback'],
  SeUnregisterLogonSessionTerminatedRoutine: ['SeRegisterLogonSessionTerminatedRoutine'],
};

/** Every function name used by the capability tables (for dataset validation). */
export function tableFunctionNames() {
  const s = new Set();
  for (const g of CAPABILITY_GROUPS) {
    for (const n of Object.keys(g.funcs)) s.add(n);
    if (g.conditional) for (const n of Object.keys(g.conditional.funcs)) s.add(n);
  }
  return [...s].sort();
}

// ---------------------------------------------------------------------------
// Chance rates of privileged-instruction byte patterns, measured on user-mode PE
// files (where these instructions cannot legitimately run, so every hit is a
// chance match inside other instructions or data). Measured with
// scanPrivilegedInstructions() over the corpus described in `corpus`; see
// tests/driverTriage.test.mjs and the scratch measurement script.
// ---------------------------------------------------------------------------
export const CHANCE_RATES = {
  corpus: '154 user-mode x86 and x64 PE files (Sysinternals tools built with MSVC, Python launcher stubs, glew32.dll, a MinGW sample, Go 386 and amd64 builds, a Rust x86_64 build), 50.75 MB of executable-section bytes',
  // matches per MB of executable bytes: raw (byte pattern only) and with context.
  // 0 matches in 50.75 MB means the rate is below about 0.06 per MB (95% upper bound, 3 / 50.75).
  rdmsr: { raw: 0.83, context: 0 },
  wrmsr: { raw: 0.51, context: 0 },
  movFromCr: { raw: 0, context: 0 },
  movToCr: { raw: 0, context: 0 },
  cr8: { raw: 0, context: 0 },
  portIo: { raw: null, context: 0.04 },
  ioctl: { raw: null, context: 1.34 },
};

// ---------------------------------------------------------------------------
// String extraction (UTF-16LE and ASCII), device names, SDDL
// ---------------------------------------------------------------------------

function isPrint(c) { return c >= 0x20 && c < 0x7f; }

/** All printable UTF-16LE strings of at least minLen characters: [{ offset, text }]. No cap. */
export function utf16Strings(bytes, minLen = 4) {
  const out = [];
  for (let align = 0; align < 2; align++) {
    let start = -1, s = '';
    for (let i = align; i + 1 < bytes.length; i += 2) {
      const c = bytes[i] | (bytes[i + 1] << 8);
      if (isPrint(c)) { if (start < 0) start = i; s += String.fromCharCode(c); }
      else { if (s.length >= minLen) out.push({ offset: start, text: s }); start = -1; s = ''; }
    }
    if (s.length >= minLen) out.push({ offset: start, text: s });
  }
  out.sort((a, b) => a.offset - b.offset);
  return out;
}

/** All printable ASCII strings of at least minLen characters: [{ offset, text }]. No cap. */
export function asciiStrings(bytes, minLen = 4) {
  const out = [];
  let start = -1, s = '';
  for (let i = 0; i < bytes.length; i++) {
    const c = bytes[i];
    if (isPrint(c)) { if (start < 0) start = i; s += String.fromCharCode(c); }
    else { if (s.length >= minLen) out.push({ offset: start, text: s }); start = -1; s = ''; }
  }
  if (s.length >= minLen) out.push({ offset: start, text: s });
  return out;
}

const NAME_KINDS = [
  { kind: 'device', re: /^\\Device\\[^\s\\]/i },
  { kind: 'dos-device', re: /^\\(DosDevices|\?\?|GLOBAL\?\?)\\(Global\\)?[^\s\\]/i },
  { kind: 'win32-device-path', re: /^\\\\\.\\[^\s\\]/ },
  { kind: 'driver-object', re: /^\\(Driver|FileSystem)\\/i },
  { kind: 'callback-object', re: /^\\Callback\\/i },
  { kind: 'registry-path', re: /^\\Registry\\/i },
  { kind: 'object-directory', re: /^\\(BaseNamedObjects|KernelObjects|ObjectTypes|Sessions|RPC Control)\b/i },
];

function classifyName(text) {
  for (const k of NAME_KINDS) if (k.re.test(text)) return k.kind;
  return null;
}

const SDDL_RE = /(?:O:[A-Za-z0-9-]+)?(?:G:[A-Za-z0-9-]+)?D:[PAIRU]*(?:\([^()]*\))+(?:S:[PAIRU]*(?:\([^()]*\))*)?/;

// SIDs in SDDL that make a device reachable by ordinary users.
const BROAD_SIDS = {
  WD: 'Everyone', BU: 'Builtin Users', AU: 'Authenticated Users', IU: 'Interactive users', AN: 'Anonymous',
  BG: 'Builtin Guests', DU: 'Domain Users', RC: 'Restricted code', AC: 'All application packages', WR: 'Write restricted code',
};
const SID_NAMES = {
  SY: 'Local System', BA: 'Builtin Administrators', LS: 'Local Service', NS: 'Network Service', CO: 'Creator Owner',
  RD: 'Remote Desktop Users', PU: 'Power Users', SO: 'Server Operators', BO: 'Backup Operators', ...BROAD_SIDS,
};

/** Parse an SDDL string into owner/group/ACEs and decide whether it is restrictive. */
export function parseSddl(sddl) {
  const m = String(sddl).match(/D:([PAIRU]*)((?:\([^()]*\))+)/);
  const res = { sddl, daclFlags: m ? m[1] : '', aces: [], broad: [], restrictive: false };
  if (!m) return res;
  for (const a of m[2].match(/\([^()]*\)/g) || []) {
    const parts = a.slice(1, -1).split(';');
    const [type, flags, rights, objGuid, inhGuid, sid] = parts;
    const ace = { raw: a, type, flags, rights, sid: sid || '', sidName: SID_NAMES[sid] || sid || '' };
    res.aces.push(ace);
    if ((type === 'A' || type === 'OA') && BROAD_SIDS[sid]) res.broad.push(ace);
    void objGuid; void inhGuid;
  }
  res.restrictive = res.aces.length > 0 && res.broad.length === 0;
  return res;
}

/** Device, DOS-device and other object-manager names plus SDDL strings found in the file. */
export function extractDriverStrings(bytes) {
  const names = [];
  const sddl = [];
  const seen = new Set();
  const take = (list, encoding) => {
    for (const s of list) {
      const t = s.text.trim();
      const kind = classifyName(t);
      if (kind) {
        const k = encoding + '|' + t;
        if (!seen.has(k)) { seen.add(k); names.push({ kind, text: t, encoding, offset: s.offset }); }
      }
      const sm = t.match(SDDL_RE);
      if (sm && /\(/.test(sm[0])) {
        const k = 'sddl|' + encoding + '|' + sm[0];
        if (!seen.has(k)) { seen.add(k); sddl.push({ ...parseSddl(sm[0]), encoding, offset: s.offset }); }
      }
    }
  };
  take(utf16Strings(bytes, 4), 'UTF-16LE');
  take(asciiStrings(bytes, 4), 'ASCII');
  names.sort((a, b) => a.offset - b.offset);
  sddl.sort((a, b) => a.offset - b.offset);
  return { names, sddl };
}

// ---------------------------------------------------------------------------
// Privileged-instruction byte scan
// ---------------------------------------------------------------------------

const KNOWN_MSRS = {
  0x10: 'IA32_TIME_STAMP_COUNTER', 0x1b: 'IA32_APIC_BASE', 0x3a: 'IA32_FEATURE_CONTROL', 0x8b: 'IA32_BIOS_SIGN_ID',
  0xe7: 'IA32_MPERF', 0xe8: 'IA32_APERF', 0x174: 'IA32_SYSENTER_CS', 0x175: 'IA32_SYSENTER_ESP', 0x176: 'IA32_SYSENTER_EIP',
  0x198: 'IA32_PERF_STATUS', 0x199: 'IA32_PERF_CTL', 0x19c: 'IA32_THERM_STATUS', 0x1a0: 'IA32_MISC_ENABLE',
  0x1a2: 'MSR_TEMPERATURE_TARGET', 0x1b1: 'IA32_PACKAGE_THERM_STATUS', 0x1d9: 'IA32_DEBUGCTL', 0x277: 'IA32_PAT',
  0x480: 'IA32_VMX_BASIC', 0x481: 'IA32_VMX_PINBASED_CTLS', 0x482: 'IA32_VMX_PROCBASED_CTLS', 0x483: 'IA32_VMX_EXIT_CTLS',
  0x484: 'IA32_VMX_ENTRY_CTLS', 0x485: 'IA32_VMX_MISC', 0x48b: 'IA32_VMX_PROCBASED_CTLS2', 0x48c: 'IA32_VMX_EPT_VPID_CAP', 0x606: 'MSR_RAPL_POWER_UNIT', 0x611: 'MSR_PKG_ENERGY_STATUS',
  0xc0000080: 'IA32_EFER', 0xc0000081: 'IA32_STAR', 0xc0000082: 'IA32_LSTAR (64-bit system call entry)',
  0xc0000083: 'IA32_CSTAR', 0xc0000084: 'IA32_FMASK', 0xc0000100: 'IA32_FS_BASE', 0xc0000101: 'IA32_GS_BASE',
  0xc0000102: 'IA32_KERNEL_GS_BASE', 0xc0000103: 'IA32_TSC_AUX',
};
// MSRs whose modification redirects system call entry or disables protections.
const SENSITIVE_MSRS = new Set([0x174, 0x175, 0x176, 0xc0000080, 0xc0000081, 0xc0000082, 0xc0000083, 0xc0000084, 0x1d9]);

const u32At = (b, o) => (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0;

function seqAt(b, o, seq, lo, hi) {
  if (o < lo || o + seq.length > hi) return false;
  for (let i = 0; i < seq.length; i++) if (b[o + i] !== seq[i]) return false;
  return true;
}
function seqWithin(b, from, to, seq, lo, hi) {
  for (let o = Math.max(from, lo); o <= to && o + seq.length <= hi; o++) if (seqAt(b, o, seq, lo, hi)) return o;
  return -1;
}
const plausibleMsr = (v) => v <= 0x1fff || (v >= 0x40000000 && v <= 0x400000ff) || (v >= 0xc0000000 && v <= 0xc0011fff);
// mov ecx, imm32 (B9 imm32) before `off`: directly adjacent with any plausible MSR
// number, or within `span` bytes when the number is a well-known MSR.
function msrIndexBefore(b, off, span, lo) {
  for (let o = off - 5; o >= Math.max(lo, off - span); o--) {
    if (b[o] !== 0xb9) continue;
    const v = u32At(b, o + 1);
    if ((o === off - 5 && plausibleMsr(v)) || KNOWN_MSRS[v]) return { index: v, name: KNOWN_MSRS[v] || 'MSR 0x' + v.toString(16), adjacent: o === off - 5 };
  }
  return null;
}
function msrWhy(m) { return 'mov ecx, 0x' + m.index.toString(16) + ' (' + m.name + ') ' + (m.adjacent ? 'right before it' : 'shortly before it'); }
function retWithin(b, from, to, lo, hi) {
  for (let o = Math.max(from, lo); o <= to && o < hi; o++) if (b[o] === 0xc3 || (b[o] === 0xc2 && o + 2 < hi && b[o + 2] === 0x00)) return o;
  return -1;
}

// DX loads that typically precede in/out with a DX port operand (they end right before the opcode).
const DX_LOADS = [
  [0x8b, 0xd1], [0x0f, 0xb7, 0xd1], [0x66, 0x8b, 0xd1], [0x8b, 0xd0], [0x0f, 0xb7, 0xd0], [0x66, 0x8b, 0xd0],
  [0x0f, 0xb7, 0xd2], [0x8b, 0xd7], [0x0f, 0xb7, 0xd7], [0x41, 0x0f, 0xb7, 0xd0], [0x41, 0x8b, 0xd0],
];
function dxLoadBefore(b, off, lo) {
  for (const seq of DX_LOADS) if (seqAt(b, off - seq.length, seq, lo, off)) return true;
  // mov dx, imm16 / mov edx, imm32 with a port number below 0x10000 (the zero high
  // word rejects most "0F BA" bit-test encodings that also contain a BA byte).
  if (off - 4 >= lo && b[off - 4] === 0x66 && b[off - 3] === 0xba && !(off - 5 >= lo && b[off - 5] === 0x0f)) return true;
  if (off - 5 >= lo && b[off - 5] === 0xba && b[off - 2] === 0 && b[off - 1] === 0) return true;
  if (off - 4 >= lo && ((b[off - 4] === 0x8b && b[off - 3] === 0x54 && b[off - 2] === 0x24))) return true; // mov edx,[esp+x]
  if (off - 5 >= lo && ((b[off - 5] === 0x0f && b[off - 4] === 0xb7 && b[off - 3] === 0x54 && b[off - 2] === 0x24) || (b[off - 5] === 0x66 && b[off - 4] === 0x8b && b[off - 3] === 0x54 && b[off - 2] === 0x24))) return true;
  if (off - 3 >= lo && b[off - 3] === 0x8b && b[off - 2] === 0x55) return true; // mov edx,[ebp+x]
  if (off - 4 >= lo && ((b[off - 4] === 0x0f && b[off - 3] === 0xb7 && b[off - 2] === 0x55) || (b[off - 4] === 0x66 && b[off - 3] === 0x8b && b[off - 2] === 0x55))) return true;
  return false;
}

// Constant port loaded right before the in/out (mov dx, imm16 / mov edx, imm32), as hex, or null.
function constPortBefore(b, off, lo) {
  if (off - 4 >= lo && b[off - 4] === 0x66 && b[off - 3] === 0xba) return '0x' + (b[off - 2] | (b[off - 1] << 8)).toString(16);
  if (off - 5 >= lo && b[off - 5] === 0xba && b[off - 2] === 0 && b[off - 1] === 0) return '0x' + (b[off - 4] | (b[off - 3] << 8)).toString(16);
  return null;
}

const CR_VALID = new Set([0, 2, 3, 4]); // CR1, CR5-CR7 are reserved (#UD)

/** Executable sections of a parsed PE with their file ranges. */
export function executableSections(pe, len) {
  const out = [];
  for (const s of pe.sections || []) {
    const exec = (s.characteristics & 0x20000000) || (s.characteristics & 0x20);
    if (!exec || !s.rawPointer || !s.rawSize || s.rawPointer >= len) continue;
    const size = Math.min(s.rawSize, s.virtualSize || s.rawSize, len - s.rawPointer);
    if (size > 0) out.push({ name: s.name, start: s.rawPointer, end: s.rawPointer + size, virtualAddress: s.virtualAddress });
  }
  return out;
}

function newPattern(label, bytesText) { return { label, bytes: bytesText, count: 0, contextual: 0, hits: [] }; }

/**
 * Byte-level scan of executable sections for rdmsr, wrmsr, mov to/from control
 * registers and port in/out. Linear byte matching, not disassembly: a hit may lie
 * inside another instruction or in data placed in a code section.
 */
export function scanPrivilegedInstructions(bytes, pe) {
  const secs = executableSections(pe, bytes.length);
  const P = {
    rdmsr: newPattern('rdmsr (read model-specific register)', '0F 32'),
    wrmsr: newPattern('wrmsr (write model-specific register)', '0F 30'),
    movFromCr: newPattern('mov reg, CRn (read control register)', '0F 20 /r'),
    movToCr: newPattern('mov CRn, reg (write control register)', '0F 22 /r'),
    cr8: newPattern('mov to/from CR8 (IRQL changes, normal in x64 kernel code)', 'REX.R 0F 20/22 /r'),
    portIo: newPattern('in / out (port I/O, port in DX)', 'EC-EF'),
  };
  const idioms = [];
  let scanned = 0;
  for (const s of secs) {
    const b = bytes, lo = s.start, hi = s.end;
    let lastPort = -1; // offset of the previous port I/O match (for runs of in/out)
    scanned += hi - lo;
    const hit = (key, off, ctx, why, extra) => {
      const p = P[key];
      p.count++;
      if (ctx) p.contextual++;
      p.hits.push({ offset: off, rva: s.virtualAddress + (off - lo), section: s.name, context: !!ctx, why: why || '', ...(extra || {}) });
    };
    for (let o = lo; o < hi; o++) {
      const c = b[o];
      if (c === 0x0f && o + 1 < hi) {
        const n = b[o + 1];
        if (n === 0x32) { // rdmsr
          const idx = msrIndexBefore(b, o, 12, lo);
          const shl = seqWithin(b, o + 2, o + 8, [0x48, 0xc1, 0xe2, 0x20], lo, hi);
          const why = [];
          if (shl >= 0) why.push('followed by shl rdx,32 (64-bit read idiom)');
          if (idx) why.push(msrWhy(idx));
          hit('rdmsr', o, why.length > 0, why.join('; '), idx ? { msr: '0x' + idx.index.toString(16), msrName: idx.name } : null);
        } else if (n === 0x30) { // wrmsr
          const idx = msrIndexBefore(b, o, 16, lo);
          const shr = seqWithin(b, o - 12, o - 4, [0x48, 0xc1, 0xea, 0x20], lo, o);
          const movRaxRdx = seqWithin(b, o - 12, o - 3, [0x48, 0x8b, 0xc2], lo, o);
          const why = [];
          if (shr >= 0) why.push('preceded by shr rdx,32 (64-bit write idiom)');
          else if (movRaxRdx >= 0 && retWithin(b, o + 2, o + 3, lo, hi) >= 0) why.push('preceded by mov rax,rdx and followed by ret');
          if (idx) why.push(msrWhy(idx));
          hit('wrmsr', o, why.length > 0, why.join('; '), idx ? { msr: '0x' + idx.index.toString(16), msrName: idx.name, sensitive: SENSITIVE_MSRS.has(idx.index) } : null);
        } else if ((n === 0x20 || n === 0x22) && o + 2 < hi) {
          const m = b[o + 2];
          if ((m & 0xc0) !== 0xc0) continue;
          const rexR = o - 1 >= lo && (b[o - 1] & 0xf4) === 0x44 ? 8 : 0; // REX with R bit
          const cr = ((m >> 3) & 7) + rexR;
          if (!(CR_VALID.has(cr) || cr === 8)) continue;
          // CR8 is the task priority register: x64 kernel code reads and writes it
          // for every IRQL change (KeGetCurrentIrql, KeRaiseIrql inlined), so it is
          // kept apart from the other control registers.
          const key = cr === 8 ? 'cr8' : (n === 0x20 ? 'movFromCr' : 'movToCr');
          const why = [];
          if (retWithin(b, o + 3, o + 4, lo, hi) >= 0) why.push('followed by ret (accessor function)');
          if (n === 0x20 && cr === 0) {
            // CR0 write-protect clear idiom: read CR0, clear bit 16, write CR0 back.
            const andW = seqWithin(b, o + 3, o + 16, [0x25, 0xff, 0xff, 0xfe, 0xff], lo, hi);
            const btr = seqWithin(b, o + 3, o + 16, [0x0f, 0xba, 0xf0, 0x10], lo, hi);
            let and81 = -1;
            for (let k = o + 3; k <= o + 16 && k + 5 < hi; k++) if (b[k] === 0x81 && (b[k + 1] & 0xf8) === 0xe0 && u32At(b, k + 2) === 0xfffeffff) { and81 = k; break; }
            const clr = [andW, btr, and81].filter((x) => x >= 0);
            if (clr.length) {
              const w = seqWithin(b, Math.min(...clr), Math.min(...clr) + 16, [0x0f, 0x22], lo, hi);
              if (w >= 0 && w + 2 < hi && ((b[w + 2] >> 3) & 7) === 0 && (b[w + 2] & 0xc0) === 0xc0) {
                why.push('CR0 write-protect clear sequence');
                idioms.push({ kind: 'CR0 write-protect bit cleared (read CR0, clear bit 16, write CR0)', offset: o, rva: s.virtualAddress + (o - lo), section: s.name });
              }
            }
          }
          // report the instruction start (the REX prefix for CR8)
          hit(key, rexR ? o - 1 : o, why.length > 0, why.join('; '), { register: 'CR' + cr });
        }
      } else if (c >= 0xec && c <= 0xef) {
        const pre = o - 1 >= lo && b[o - 1] === 0x66 ? o - 1 : o;
        const near = lastPort >= 0 && o - lastPort <= 24;
        if (dxLoadBefore(b, pre, lo) || near) {
          const op = (c === 0xec || c === 0xed) ? 'in' : 'out';
          const size = (c === 0xec || c === 0xee) ? 'byte' : (pre !== o ? 'word' : 'dword');
          const strict = dxLoadBefore(b, pre, lo);
          let port = strict ? constPortBefore(b, pre, lo) : null;
          if (!strict) {
            // in a run of port I/O the port is often loaded a few instructions earlier
            for (let k = pre - 5; k >= Math.max(lo, pre - 12); k--) if (b[k] === 0xba && b[k + 3] === 0 && b[k + 4] === 0) { port = '0x' + (b[k + 1] | (b[k + 2] << 8)).toString(16); break; }
          }
          hit('portIo', o, true, (strict ? 'DX loaded right before' : 'within 24 bytes of another port I/O match') + ' (' + op + ' ' + size + ', port ' + (port || 'in DX') + ')', { op, size, port });
          if (strict) lastPort = o; // only DX-load matches open a window, so runs do not chain on chance bytes
        }
      }
      // in/out with an immediate port (E4-E7 ib) are not counted: "E5 5D C3" is
      // also the tail of the common epilogue "mov esp,ebp / pop ebp / ret", and
      // measured on user-mode code these byte forms matched hundreds of times per MB.
    }
  }
  return {
    sections: secs.map((s) => ({ name: s.name, offset: s.start, size: s.end - s.start })),
    bytesScanned: scanned,
    patterns: P,
    idioms,
    caveat: 'Byte matching in executable sections, not disassembly. A match can sit inside a longer instruction, in a jump table or in data the compiler placed in a code section. rdmsr/wrmsr/mov CRn are counted on every byte pattern ("raw") and separately when typical compiler context surrounds them ("context"); single-byte in/out opcodes are only counted with a DX load right before them because the bare bytes occur constantly by chance.',
  };
}

// ---------------------------------------------------------------------------
// IOCTL code candidates
// ---------------------------------------------------------------------------

const METHODS = ['METHOD_BUFFERED', 'METHOD_IN_DIRECT', 'METHOD_OUT_DIRECT', 'METHOD_NEITHER'];
const ACCESS = ['FILE_ANY_ACCESS', 'FILE_READ_ACCESS', 'FILE_WRITE_ACCESS', 'FILE_READ_ACCESS | FILE_WRITE_ACCESS'];

/** Decode a CTL_CODE value. */
export function decodeIoctl(v) {
  v >>>= 0;
  return {
    code: '0x' + v.toString(16).padStart(8, '0'),
    deviceType: '0x' + (v >>> 16).toString(16),
    function: '0x' + ((v >>> 2) & 0xfff).toString(16),
    method: METHODS[v & 3],
    access: ACCESS[(v >>> 14) & 3],
  };
}

/**
 * Immediate operands of cmp/sub against EAX or a 32-bit register (3D, 2D, 81 /7,
 * 81 /5), directly followed by a conditional jump, that look like IOCTL codes with
 * device type FILE_DEVICE_UNKNOWN (0x22) or a vendor device type (0x8000-0xFFFF,
 * minus status-code facilities and opcode-byte look-alikes, and only when two or
 * more codes form a cluster). Heuristic: switch statements in dispatch routines
 * compare the IOCTL code this way. opts.vendorTypes=false limits it to 0x22,
 * opts.requireJcc=false drops the branch requirement.
 */
// High words that are status codes, HRESULT facilities, negative numbers or
// padding rather than vendor device types.
const NOT_DEVICE_TYPES = new Set([0x8000, 0x8001, 0x8002, 0x8004, 0x8007, 0x8009, 0x8010, 0x8013, 0xc000, 0xc001, 0xc002, 0xc004, 0xc007, 0xc00d, 0xc01e, 0xc0e9, 0x800b, 0xe043, 0xe06d, 0xcccc, 0x9090, 0xffff, 0xfffe]);
// Low bytes of a high word that are x86 opcode / prefix bytes (test, mov, lea, 0F,
// REX): such values come from misaligned reads of instruction bytes.
const OPCODE_LOW_BYTES = new Set([0x00, 0xff, 0x84, 0x85, 0x89, 0x8b, 0x8d, 0x0f, 0x48, 0x49, 0x4c, 0x4d]);

export function scanIoctlCandidates(bytes, pe, opts = {}) {
  const secs = executableSections(pe, bytes.length);
  const byCode = new Map();
  for (const s of secs) {
    for (let o = s.start; o + 5 <= s.end; o++) {
      let immOff = -1;
      if (bytes[o] === 0x3d || bytes[o] === 0x2d) immOff = o + 1;
      else if (bytes[o] === 0x81 && o + 6 <= s.end && ((bytes[o + 1] & 0xf8) === 0xf8 || (bytes[o + 1] & 0xf8) === 0xe8)) immOff = o + 2;
      if (immOff < 0 || immOff + 4 > s.end) continue;
      // a switch compares and branches: require a conditional jump right after
      const j = immOff + 4;
      if (opts.requireJcc !== false && !(j < s.end && ((bytes[j] >= 0x70 && bytes[j] <= 0x7f) || (bytes[j] === 0x0f && j + 1 < s.end && bytes[j + 1] >= 0x80 && bytes[j + 1] <= 0x8f)))) continue;
      const v = u32At(bytes, immOff);
      const dt = v >>> 16;
      if (!(dt === 0x22 || (opts.vendorTypes !== false && dt >= 0x8000 && dt <= 0xffff && !NOT_DEVICE_TYPES.has(dt) && !OPCODE_LOW_BYTES.has(dt & 0xff)))) continue;
      if ((v & 0xffff) === 0 || (v & 0xffff) === 0xffff) continue;
      const k = v >>> 0;
      if (!byCode.has(k)) byCode.set(k, { ...decodeIoctl(k), count: 0, offsets: [] });
      const e = byCode.get(k);
      e.count++;
      e.offsets.push(o);
    }
  }
  // Vendor device types are kept only when at least two distinct codes share the
  // device type and access bits with function numbers within 0x100 of each other
  // (a dispatch switch); a lone value in that range is usually a misaligned read.
  const all = [...byCode.values()];
  const keep = all.filter((x) => {
    const v = parseInt(x.code, 16);
    if ((v >>> 16) === 0x22) return true;
    const fn = (v >>> 2) & 0xfff;
    return all.some((y) => {
      if (y === x) return false;
      const w = parseInt(y.code, 16);
      return (w >>> 16) === (v >>> 16) && ((w >>> 14) & 3) === ((v >>> 14) & 3) && Math.abs(((w >>> 2) & 0xfff) - fn) <= 0x100;
    });
  });
  return keep.sort((a, b) => a.offsets[0] - b.offsets[0]);
}

// ---------------------------------------------------------------------------
// Driver detection
// ---------------------------------------------------------------------------

function detectDriver(pe, deep) {
  const evidence = [];
  const against = [];
  const dlls = pe.imports.map((i) => String(i.dll || '').toLowerCase());
  const kernel = dlls.filter(isKernelModule);
  const user = dlls.filter((d) => !isKernelModule(d));
  const native = pe.subsystem === 1;
  const secNames = pe.sections.map((s) => s.name);
  const initPage = secNames.filter((n) => n === 'INIT' || /^PAGE/.test(n));
  const wdmFlag = (pe.dllChars & 0x2000) !== 0;
  const vi = deep && !deep.error ? deep.versionInfo : null;
  const vftDrv = !!(vi && vi.fixed && vi.fixed.fileType === 3);
  if (native) evidence.push('Subsystem is NATIVE (1)');
  if (kernel.length) evidence.push('Imports from kernel-mode modules: ' + [...new Set(kernel)].join(', '));
  if (initPage.length) evidence.push('Driver-style sections: ' + initPage.join(', ') + ' (INIT is discarded after DriverEntry, PAGE* is pageable kernel code)');
  if (wdmFlag) evidence.push('IMAGE_DLLCHARACTERISTICS_WDM_DRIVER flag set');
  if (vftDrv) evidence.push('Version info file type is VFT_DRV (' + vi.fixed.fileSubtypeName + ')');
  if (user.length) against.push('Imports from user-mode modules: ' + [...new Set(user)].join(', '));
  if (pe.isDotNet) return { isDriver: false, reason: 'This is a .NET assembly, not a kernel driver.', evidence, against };
  if (pe.subsystem >= 10 && pe.subsystem <= 13) return { isDriver: false, reason: 'This is an EFI image (subsystem ' + pe.subsystemName + '), not a Windows kernel driver.', evidence, against };
  if (native && kernel.length) return { isDriver: true, confidence: user.length ? 'medium' : 'high', evidence, against, anomalies: user.length ? [{ title: 'Kernel driver imports user-mode modules', text: 'A kernel driver should not import user-mode modules (' + [...new Set(user)].join(', ') + ').' }] : [] };
  if (native && user.length && !kernel.length) return { isDriver: false, reason: 'Native-subsystem user-mode program (imports ' + [...new Set(user)].join(', ') + ' and no kernel module), like the session manager or boot-time disk checker.', evidence, against };
  if (native && !pe.imports.length && (initPage.length || wdmFlag || vftDrv)) return { isDriver: true, confidence: 'low', evidence, against, anomalies: [{ title: 'Driver without imports', text: 'Native image without any imports: it must resolve kernel routines itself, which is unusual for a legitimate driver.' }] };
  if (!native && kernel.some((d) => KERNEL_IMAGES.has(d) || /^hal/.test(d)) && !user.length) return { isDriver: true, confidence: 'medium', evidence, against, anomalies: [{ title: 'Kernel imports without the NATIVE subsystem', text: 'Imports the kernel but the subsystem is ' + pe.subsystemName + ' instead of NATIVE.' }] };
  if (native) return { isDriver: false, reason: 'Native subsystem but no kernel imports, no driver sections and no driver flags.', evidence, against };
  return { isDriver: false, reason: 'Not a kernel driver: subsystem ' + pe.subsystemName + (user.length ? ', imports user-mode modules (' + [...new Set(user)].slice(0, 99).join(', ') + ')' : '') + (kernel.length ? '' : ', no imports from ntoskrnl.exe or HAL') + '.', evidence, against };
}

function driverModels(importSet, dlls) {
  const models = [];
  const seen = new Set();
  for (const d of dlls) {
    const m = MODEL_BY_MODULE[d];
    if (!m || seen.has(m.id + m.name)) continue;
    seen.add(m.id + m.name);
    let name = m.name, note = m.note;
    if (m.id === 'fltmgr') {
      if (importSet.has('FltRegisterFilter')) { name = 'File system minifilter'; note = 'Registers with the Filter Manager (FltRegisterFilter).'; }
      else note = 'Imports Filter Manager routines but not FltRegisterFilter: it uses the filter API without being a minifilter itself.';
    }
    if (m.id === 'wfp') {
      const reg = [...importSet].filter((n) => /^FwpsCalloutRegister\d$/.test(n));
      if (reg.length) { name = 'WFP callout driver'; note = 'Registers callouts (' + reg.join(', ') + ').'; }
      else note = 'Imports fwpkclnt.sys without a callout registration import.';
    }
    if (m.id === 'ndis') {
      const kinds = [];
      if (importSet.has('NdisMRegisterMiniportDriver')) kinds.push('miniport');
      if (importSet.has('NdisFRegisterFilterDriver')) kinds.push('lightweight filter');
      if (importSet.has('NdisRegisterProtocolDriver')) kinds.push('protocol');
      if (kinds.length) name = 'NDIS ' + kinds.join(' + ') + ' driver';
      else note = 'No NDIS driver registration import: it uses NDIS helper routines (for example buffer pools).';
    }
    models.push({ id: m.id, name, module: d, note });
  }
  const attach = ['IoAttachDevice', 'IoAttachDeviceToDeviceStack', 'IoAttachDeviceToDeviceStackSafe', 'IoAttachDeviceByPointer'].filter((n) => importSet.has(n));
  if (attach.length) models.push({ id: 'filter', name: 'Device filter driver (attaches to another device stack)', module: null, note: 'Imports ' + attach.join(', ') + '.' });
  const framework = models.some((m) => ['kmdf', 'ndis', 'wfp', 'storage', 'display', 'ks', 'audio', 'hid'].includes(m.id) || m.name === 'File system minifilter');
  if (!framework) models.unshift({ id: 'wdm', name: 'WDM (classic driver model, no framework import)', module: null, note: 'DriverEntry fills the dispatch table itself; IRP_MJ_DEVICE_CONTROL is the IOCTL entry point.' });
  return models;
}

// ---------------------------------------------------------------------------
// Signing facts
// ---------------------------------------------------------------------------

function signingFacts(auth) {
  if (!auth || auth.error) return { available: false, error: auth ? auth.error : 'not analysed', signed: false, signatures: [] };
  const out = {
    available: true,
    signed: !!auth.signed,
    checks: auth.checks,
    authentihashSha256: auth.authentihash ? auth.authentihash.sha256 : null,
    authentihashSha1: auth.authentihash ? auth.authentihash.sha1 : null,
    signatures: [],
    microsoftHardwareSigned: false,
    crossSigned: false,
    selfSigned: false,
    testCertificate: false,
    findings: (auth.findings || []).map((f) => ({ severity: f.severity, message: f.message })),
  };
  for (const { sig, path } of allSignatures(auth)) {
    const certs = sig.certificates || [];
    for (const c of certs) {
      if (/Microsoft Windows Hardware Compatibility Publisher|Microsoft Windows Third Party Component|Microsoft Windows Hardware Abstraction/i.test(c.subject || '')) out.microsoftHardwareSigned = true;
      if (/Microsoft Code Verification Root/i.test((c.subject || '') + ' ' + (c.issuer || ''))) out.crossSigned = true;
    }
    for (const s of sig.signers || []) {
      const leaf = certs.find((c) => c.index === s.certIndex) || null;
      const ts = (s.counterSignatures || []).find((cs) => cs.time) || null;
      if (leaf && leaf.selfSigned) out.selfSigned = true;
      if (leaf && /test|wdktestcert|do not trust/i.test(leaf.subject || '')) out.testCertificate = true;
      out.signatures.push({
        path,
        signer: s.signerName || (leaf ? leaf.cn : null),
        signerSubject: s.signerSubject || null,
        issuer: leaf ? leaf.issuer : null,
        serial: leaf ? leaf.serial : null,
        notBefore: leaf ? leaf.notBefore : null,
        notAfter: leaf ? leaf.notAfter : null,
        thumbprintSha1: leaf ? leaf.sha1 : null,
        digestAlgorithm: sig.fileDigestAlgorithm || null,
        fileDigestMatches: sig.fileDigestMatches,
        signatureValid: s.signatureCheck ? s.signatureCheck.valid : null,
        timestamp: ts ? ts.time : null,
        timestampKind: ts ? ts.kind : null,
        programName: s.opus ? s.opus.programName : null,
      });
    }
  }
  return out;
}

// ---------------------------------------------------------------------------
// Findings
// ---------------------------------------------------------------------------

const ATTACK = {
  T1068: 'Exploitation for Privilege Escalation',
  T1014: 'Rootkit',
  'T1562.001': 'Impair Defenses: Disable or Modify Tools',
};

function buildFindings(r) {
  const F = [];
  const add = (severity, title, rationale, evidence, attackId) => F.push({ severity, title, rationale, evidence: evidence || [], attack: attackId ? { id: attackId, name: ATTACK[attackId] } : null });
  const has = (n) => r.importSet.has(n);
  const grp = (id) => (r.capabilities.find((g) => g.id === id) || { imports: [] }).imports;
  const names = (id) => grp(id).map((x) => x.name);
  const ac = r.deviceAccess;
  const exposed = r.device.createsDevice || r.device.symbolicLink;
  const openDevice = exposed && (ac.state === 'none-visible' || ac.state === 'sddl-permissive');
  const deviceTxt = ac.state === 'sddl-permissive'
    ? 'creates a device object whose SDDL grants access to ' + [...new Set(ac.broad.map((a) => a.sidName))].join(', ')
    : 'creates a device object without a restrictive security descriptor';
  const phys = names('physical_memory');
  const ins = r.instructions ? r.instructions.patterns : null;

  // physical memory
  if (phys.length && openDevice) {
    add('high', 'Maps physical memory and ' + deviceTxt, 'Maps physical memory and ' + deviceTxt + ' - the combination typical of drivers abused for kernel read/write. If the device can be opened by a normal user, any user-mode program may be able to ask the driver to map arbitrary physical memory.', phys.concat(r.device.names.map((n) => n.text)), 'T1068');
  } else if (phys.length && exposed) {
    add('medium', 'Maps physical memory and exposes a device', 'Physical memory access combined with a user-reachable device. ' + (ac.state === 'framework' ? 'The device is created through the driver framework, so its security descriptor is not visible statically.' : 'A security descriptor is applied (' + ac.summary + '), which limits who can open the device; verify it on the host.'), phys);
  } else if (phys.length) {
    add('medium', 'Maps physical memory', 'The driver can map physical memory. No device object creation import was found, so user mode may not be able to drive this directly.', phys);
  }

  // cross-process memory
  const xproc = names('cross_process_memory').filter((n) => n !== 'ZwQueryVirtualMemory');
  const xcopy = xproc.filter((n) => n !== 'MmProbeAndLockProcessPages');
  const attach = has('KeStackAttachProcess') || has('KeAttachProcess');
  const lookup = has('PsLookupProcessByProcessId') || has('ZwOpenProcess');
  if (xproc.length) {
    if (openDevice && xcopy.length) add('high', 'Copies memory between processes and ' + deviceTxt, 'Imports ' + xproc.join(', ') + ', which read or write the memory of another process, and ' + deviceTxt + ': user-mode callers may be able to read or modify protected processes (for example credential stores or security products) through it.', xproc);
    else if (xcopy.length) add('medium', 'Copies memory between processes', 'Imports ' + xproc.join(', ') + ', which read or write the memory of another process.', xproc);
    else add('medium', 'Locks memory pages of other processes', 'Imports MmProbeAndLockProcessPages, which locks pages of another process so the driver can access them.' + (openDevice ? ' The driver also ' + deviceTxt + '.' : ''), xproc);
  } else if (attach && lookup) {
    add('medium', 'Enters the address space of other processes', 'Looks up processes by ID and attaches to their address space (KeStackAttachProcess / KeAttachProcess). Monitoring and security drivers do this to read process details; the same capability reads or changes any process memory.' + (openDevice ? ' The driver also ' + deviceTxt + '.' : ''), ['KeStackAttachProcess / KeAttachProcess', 'PsLookupProcessByProcessId / ZwOpenProcess'].filter(Boolean));
  }
  // process handles handed out through a device
  const opensProc = has('ZwOpenProcess') || (has('ObOpenObjectByPointer') && has('PsLookupProcessByProcessId'));
  if (opensProc && openDevice && !has('ZwTerminateProcess')) add('medium', 'Opens handles to arbitrary processes and ' + deviceTxt, 'Opens processes chosen by ID from kernel mode, where process protection does not apply. If such handles are created for the calling program, protected processes become accessible to it; drivers of this kind have been abused to terminate or tamper with security products.', ['ZwOpenProcess', 'ObOpenObjectByPointer', 'PsLookupProcessByProcessId'].filter(has));

  // MSR writes
  if (ins) {
    const w = ins.wrmsr.hits.filter((h) => h.context);
    const sens = w.filter((h) => h.sensitive);
    if (sens.length) add(openDevice ? 'high' : 'medium', 'wrmsr bytes next to a load of a system-call or protection MSR index', 'Instruction bytes that write ' + [...new Set(sens.map((h) => h.msrName))].join(', ') + ' were found. Writing these registers redirects system call entry or changes protection features; legitimate drivers rarely do this.' + (openDevice ? ' The driver also ' + deviceTxt + '.' : ''), sens.map((h) => 'offset 0x' + h.offset.toString(16) + ' ' + h.msrName));
    else if (w.length && openDevice) add('medium', 'wrmsr instruction bytes with compiler context and ' + deviceTxt, 'Model-specific register write bytes appear in a typical compiler sequence, and the driver ' + deviceTxt + '. Drivers that pass MSR numbers and values from IOCTLs straight to wrmsr are a known abuse class; whether this one does cannot be decided without disassembly.', w.map((h) => 'offset 0x' + h.offset.toString(16)));
    else if (w.length) add('low', 'wrmsr instruction bytes with compiler context', 'Model-specific register write bytes appear in a typical compiler sequence. Hardware monitoring, power management and virtualization drivers do this legitimately.', w.map((h) => 'offset 0x' + h.offset.toString(16)));
    const p = ins.portIo.hits;
    const halPorts = names('hardware_io').filter((n) => /PORT|BusData/.test(n));
    const strictPorts = p.filter((h) => h.why.startsWith('DX loaded'));
    const fixed = strictPorts.length > 0 && strictPorts.every((h) => h.port) && !halPorts.length;
    const portList = [...new Set(p.map((h) => h.port).filter(Boolean))].join(', ');
    if (fixed && p.length) add('low', 'Port I/O on fixed port numbers ' + portList, 'Every port I/O match with a visible port loads a constant port number (' + portList + '), which points to access to specific hardware rather than a generic port interface driven by callers.', p.map((h) => 'offset 0x' + h.offset.toString(16)));
    else if ((p.length || halPorts.length) && openDevice) add('medium', 'Port I/O or bus configuration access and ' + deviceTxt, 'The driver contains port I/O (' + p.length + ' contextual instruction match(es)' + (halPorts.length ? ', imports ' + halPorts.join(', ') : '') + ') and ' + deviceTxt + '. Drivers that forward port numbers from IOCTLs give user mode direct hardware access (firmware, embedded controller, PCI configuration).', halPorts.concat(p.map((h) => 'offset 0x' + h.offset.toString(16))));
    const crw = ins.movToCr.hits.filter((h) => h.context && h.register !== 'CR8');
    if (crw.length && !r.instructions.idioms.length) add('medium', 'Control register write bytes with accessor context (' + [...new Set(crw.map((h) => h.register))].join(', ') + ')', 'Writing CR0 or CR4 can switch off write protection or SMEP/SMAP, writing CR3 switches address spaces. Hypervisors and memory tools do this legitimately; as raw bytes this is a pointer for disassembly, not proof.', crw.map((h) => 'offset 0x' + h.offset.toString(16) + ' ' + h.register));
    if (r.instructions.idioms.length) {
      const ssdt = has('KeServiceDescriptorTable');
      add('high', 'Clears the CR0 write-protect bit' + (ssdt ? ' and references the system service table' : ''), 'A read-CR0, clear-bit-16, write-CR0 byte sequence was found. Turning off write protection lets code patch read-only kernel memory' + (ssdt ? '; together with the KeServiceDescriptorTable import this is the classic way of hooking system calls to hide files, processes or registry keys' : '') + '.', r.instructions.idioms.map((i) => 'offset 0x' + i.offset.toString(16) + ' (' + i.section + ')'), ssdt ? 'T1014' : null);
    }
  }
  if (has('KeServiceDescriptorTable') && !(r.instructions && r.instructions.idioms.length)) {
    add('medium', 'References the system service dispatch table', 'Imports KeServiceDescriptorTable (x86). Code that reads or hooks system call entries uses it; some older security products did as well.', ['KeServiceDescriptorTable']);
  }

  // token manipulation
  const tokGet = ['PsReferencePrimaryToken', 'ZwOpenProcessToken', 'ZwOpenProcessTokenEx', 'PsReferenceImpersonationToken'].filter(has);
  const tokSet = ['ZwDuplicateToken', 'ZwSetInformationToken', 'ZwAdjustPrivilegesToken', 'PsAssignImpersonationToken'].filter(has);
  if (tokGet.length && (tokSet.length || has('ZwSetInformationProcess')) && (lookup || has('PsInitialSystemProcess'))) {
    add('high', 'Can copy or replace process tokens', 'Looks up processes by ID, obtains their tokens and duplicates or assigns tokens' + (has('ZwSetInformationProcess') ? ', and imports ZwSetInformationProcess, which can set a process primary token' : '') + '. This is the capability used to give a process the identity of SYSTEM or another process.', tokGet.concat(tokSet, has('ZwSetInformationProcess') ? ['ZwSetInformationProcess'] : []));
  } else if (tokGet.length && tokSet.length) {
    add('medium', 'Manipulates security tokens', 'Obtains and modifies or duplicates tokens.', tokGet.concat(tokSet));
  }

  // process termination
  if (has('ZwTerminateProcess') && (lookup || has('ObOpenObjectByPointer'))) {
    const ev = ['ZwTerminateProcess'].concat(['PsLookupProcessByProcessId', 'ZwOpenProcess', 'ObOpenObjectByPointer'].filter(has));
    if (openDevice) add('high', 'Terminates arbitrary processes and ' + deviceTxt, 'Opens processes chosen by ID and terminates them from kernel mode, where process protection does not stop it, and ' + deviceTxt + '. This combination is how drivers are abused to kill security products.', ev, 'T1562.001');
    else add('medium', 'Can terminate arbitrary processes', 'Opens processes chosen by ID and terminates them from kernel mode.', ev);
  } else if (has('ZwTerminateProcess')) {
    // Termination without a visible lookup / open: the handle can come from a
    // routine resolved at run time, from a caller, from a process callback,
    // or be the current process (a legitimate cleanup pattern).
    const ev = ['ZwTerminateProcess'].concat(['MmGetSystemRoutineAddress', 'PsSetCreateProcessNotifyRoutine', 'PsSetCreateProcessNotifyRoutineEx', 'PsSetCreateProcessNotifyRoutineEx2'].filter(has));
    const sources = [];
    if (has('MmGetSystemRoutineAddress')) sources.push('MmGetSystemRoutineAddress is imported, so a lookup or open routine can be resolved at run time');
    if (['PsSetCreateProcessNotifyRoutine', 'PsSetCreateProcessNotifyRoutineEx', 'PsSetCreateProcessNotifyRoutineEx2'].some(has)) sources.push('a process-creation callback is registered, which gives the driver the ID of every new process');
    add(openDevice ? 'medium' : 'low', 'Terminates processes from kernel mode' + (openDevice ? ' and ' + deviceTxt : ''),
      'Imports ZwTerminateProcess. A kernel-mode handle is not subject to the access checks and process protection that stop user-mode termination, so drivers that terminate processes chosen by a caller are the classic tool for killing security products. ' +
      'No process lookup or open routine (PsLookupProcessByProcessId, ZwOpenProcess, ObOpenObjectByPointer) is imported, so where the handle comes from is not visible statically' + (sources.length ? ': ' + sources.join('; ') : '') + '. ' +
      'A driver can also pass the current-process handle to end its own worker process, which is benign. Check the IOCTL handler for a process ID taken from the input buffer.', ev, openDevice ? 'T1562.001' : undefined);
  }

  // callbacks
  const removeOnly = Object.keys(REMOVE_PAIRS).filter((rm) => has(rm) && !REMOVE_PAIRS[rm].some(has));
  if (removeOnly.length) add('medium', 'Removes kernel callbacks of a kind it never registers', 'Imports ' + removeOnly.join(', ') + ' without the matching registration routine. A driver normally removes only callbacks it registered itself; removal without registration suggests it removes callbacks of other drivers, a way of blinding security products.', removeOnly);
  const reg = names('callback_register');
  if (reg.length) add('info', 'Registers kernel callbacks', 'Registers ' + reg.join(', ') + '. Security products, monitoring tools and anti-cheat drivers do this; so do rootkits that hide or protect processes.' + (has('ObRegisterCallbacks') ? ' ObRegisterCallbacks can strip access rights from handles to chosen processes.' : ''), reg);

  // inventory of other drivers
  const inv = ['IoEnumerateRegisteredFiltersList', 'FltEnumerateFilters', 'FltEnumerateInstances', 'FltGetFilterInformation'].filter(has);
  if (inv.length && !has('FltRegisterFilter')) add('medium', 'Enumerates other drivers filters without being a filter itself', 'Imports ' + inv.join(', ') + ' but does not register a minifilter. Listing other filters (security products hook file I/O this way) from a driver that is not a filter is typical of tools that inspect or tamper with security products.', inv);

  if (has('ZwLoadDriver')) add('medium', 'Loads other drivers', 'Imports ZwLoadDriver: it can load further drivers from kernel mode.', ['ZwLoadDriver']);
  const dbg = ['KdDisableDebugger', 'KdChangeOption'].filter(has);
  if (dbg.length) add('medium', 'Changes kernel debugger state', 'Imports ' + dbg.join(', ') + '. Disabling the kernel debugger hinders analysis.', dbg);
  if (has('MmGetSystemRoutineAddress')) add('info', 'Resolves kernel routines at run time', 'Imports MmGetSystemRoutineAddress, so it may call routines that do not appear in its import table. Read the capability list as a lower bound.', ['MmGetSystemRoutineAddress']);

  // keyboard / stack filters
  const kbd = r.strings.names.filter((n) => /\\Device\\(KeyboardClass|PointerClass)/i.test(n.text));
  if (names('device_stack').length && kbd.length) add('medium', 'Attaches to the keyboard or mouse device stack', 'Attaches to another device stack and names ' + kbd.map((n) => n.text).join(', ') + ': it sees every keystroke or mouse event. Keyboard remappers do this; so do kernel keyloggers.', names('device_stack').concat(kbd.map((n) => n.text)));
  else if (names('device_stack').length) add('info', 'Attaches to another device stack', 'Filter drivers see and may change every request to the device below them.', names('device_stack'));

  // device exposure without a primitive
  if (exposed && openDevice && !F.some((f) => f.title.includes(deviceTxt))) {
    if (ac.state === 'sddl-permissive') add('low', 'Device SDDL grants access to broad groups', 'An SDDL string in the file grants access to ' + [...new Set(ac.broad.map((a) => a.sidName))].join(', ') + '. Whether it is applied to the main device cannot be seen statically.', ac.sddl.filter((x) => x.broad.length).map((x) => x.sddl));
    else add('low', 'Device reachable from user mode without a visible security descriptor', 'Uses plain IoCreateDevice with no SDDL string and no security-descriptor routines. The device then gets the default descriptor or one set by the INF file, which this analysis cannot see.', r.device.names.map((n) => n.text));
  }
  if (has('IoCreateUnprotectedSymbolicLink')) add('low', 'Creates an unprotected symbolic link', 'IoCreateUnprotectedSymbolicLink creates a link without the protection normally applied to symbolic links.', ['IoCreateUnprotectedSymbolicLink']);

  // signing
  const sg = r.signing;
  if (sg.available) {
    if (!sg.signed) add('medium', 'No embedded Authenticode signature', 'The file carries no embedded signature. 64-bit Windows loads unsigned drivers only with test signing enabled or a code integrity bypass. Note: drivers shipped with Windows are often catalog-signed, which leaves no signature in the file itself.', []);
    for (const s of sg.signatures) {
      if (s.fileDigestMatches === false) add('high', 'Signature does not match the file', 'The embedded file digest of the signature by "' + (s.signer || '?') + '" does not match the recomputed Authentihash: the file was modified after signing or the signature was copied from another file.', [s.path]);
      if (s.signatureValid === false) add('high', 'Signature is mathematically invalid', 'The signer signature by "' + (s.signer || '?') + '" does not verify.', [s.path]);
    }
    if (sg.selfSigned) add('medium', 'Self-signed signer certificate', 'Windows does not load a driver signed with a self-signed certificate outside test mode.', []);
    if (sg.testCertificate) add('medium', 'Test signing certificate', 'The signer certificate subject names a test certificate.', []);
    if (sg.signed) add('info', 'Signed by ' + [...new Set(sg.signatures.map((s) => s.signer).filter(Boolean))].join('; '), 'A valid-looking signature only tells who signed it. Drivers abused for kernel access are typically validly signed; check the hashes against your vulnerable-driver blocklist and the vendor.', sg.signatures.map((s) => s.signerSubject || s.signer || ''));
  }

  // packing / layout
  for (const s of r.sections) {
    if (s.perm.includes('W') && s.perm.includes('X')) add('medium', 'Writable and executable section ' + s.name, 'A section that is both writable and executable is unusual in a driver and common in packed or self-modifying code.', [s.name]);
    if (s.entropy > 7.2 && s.rawSize > 1024) add('medium', 'High-entropy section ' + s.name + ' (' + s.entropy.toFixed(2) + ')', 'Compressed or encrypted content: the real code may be unpacked at run time, so imports and strings may not reflect behaviour.', [s.name]);
  }
  for (const a of r.detection.anomalies || []) add('medium', a.title, a.text, []);
  if (r.kmdf) add('info', 'KMDF driver: framework calls are not imports', 'Device creation, IOCTL queues and security descriptors in KMDF are set through the framework function table. The import-based view above under-reports what the driver does.', ['WDFLDR.SYS']);

  const order = { high: 0, medium: 1, low: 2, info: 3 };
  F.sort((a, b) => order[a.severity] - order[b.severity]);
  return F;
}

// ---------------------------------------------------------------------------
// Main entry
// ---------------------------------------------------------------------------

async function prototypeFor(name, dll, warnings, state) {
  if (state.disabled) return null;
  try {
    const sigs = await lookupFunction(name, dll);
    if (!sigs.length) return null;
    const s = sigs[0];
    return { prototype: formatPrototype(s), module: s.moduleName || s.module, matchedAs: s.matchedAs, documented: s.documented, truncated: s.truncated };
  } catch (e) {
    state.disabled = true;
    warnings.push('WinAPI signature data could not be loaded (' + (e && e.message ? e.message : String(e)) + '); prototypes are omitted.');
    return null;
  }
}

/**
 * Static triage of a Windows kernel driver.
 * @param {Uint8Array} bytes
 * @returns {Promise<object>} `{ isDriver:false, reason }` for anything that is not a driver; never throws.
 */
export async function analyzeDriver(bytes, opts = {}) {
  try {
    if (!(bytes instanceof Uint8Array) || bytes.length === 0) return { isDriver: false, reason: 'No input bytes.' };
    const pe = parsePE(bytes);
    if (pe.error) return { isDriver: false, reason: 'Not a PE file: ' + pe.error };
    const warnings = [...(pe.warnings || [])];
    let deep = null;
    try { deep = analyzePEDeep(bytes); } catch (e) { warnings.push('Deep PE analysis failed: ' + (e && e.message ? e.message : String(e))); }
    if (deep && deep.error) { warnings.push('Deep PE analysis: ' + deep.error); deep = null; }
    if (pe.importError) warnings.push(pe.importError);
    const detection = detectDriver(pe, deep);
    if (!detection.isDriver) return { isDriver: false, reason: detection.reason, evidence: detection.evidence, against: detection.against };

    // imports
    const importList = [];
    for (const imp of pe.imports) for (const f of imp.funcs) importList.push({ dll: imp.dll, dllLower: String(imp.dll || '').toLowerCase(), name: f.name, ordinal: f.ordinal });
    const importSet = new Set(importList.filter((i) => i.name).map((i) => i.name));
    const dlls = [...new Set(pe.imports.map((i) => String(i.dll || '').toLowerCase()))];

    const strings = extractDriverStrings(bytes);
    const allText = strings.names.map((n) => n.text).join('\n');

    // capability groups
    const state = { disabled: !!opts.noSignatures };
    const grouped = new Set();
    const capabilities = [];
    for (const g of CAPABILITY_GROUPS) {
      const hits = [];
      for (const imp of importList) {
        if (!imp.name) continue;
        let note = g.funcs[imp.name];
        if (!note && g.conditional && g.conditional.funcs[imp.name] && g.conditional.pattern.test(allText)) note = g.conditional.funcs[imp.name];
        if (!note && g.modules && g.modules.includes(imp.dllLower)) note = 'imported from ' + imp.dll;
        if (!note) continue;
        hits.push({ name: imp.name, module: imp.dll, note });
        grouped.add(imp.dll + '!' + imp.name);
      }
      if (hits.length) capabilities.push({ id: g.id, title: g.title, gives: g.gives, imports: hits });
    }
    for (const g of capabilities) for (const h of g.imports) h.signature = await prototypeFor(h.name, h.module, warnings, state);
    const otherImports = importList.filter((i) => !grouped.has(i.dll + '!' + i.name)).map((i) => ({ module: i.dll, name: i.name || ('ordinal ' + i.ordinal) }));

    // device access control
    const createsDevice = importSet.has('IoCreateDevice') || importSet.has('IoCreateDeviceSecure') || importSet.has('WdmlibIoCreateDeviceSecure');
    const symbolicLink = importSet.has('IoCreateSymbolicLink') || importSet.has('IoCreateUnprotectedSymbolicLink');
    const kmdf = dlls.includes('wdfldr.sys');
    const sdApis = ['ZwSetSecurityObject', 'SeSetSecurityDescriptorInfo', 'ObSetSecurityObjectByPointer', 'SeCaptureSecurityDescriptor'].filter((n) => importSet.has(n));
    const permissive = strings.sddl.filter((s) => s.broad.length);
    const restrictive = strings.sddl.filter((s) => s.restrictive);
    let accessState, summary;
    if (!createsDevice && !symbolicLink && !kmdf) { accessState = 'no-device'; summary = 'No device object creation import.'; }
    else if (permissive.length) { accessState = 'sddl-permissive'; summary = 'SDDL granting access to broad groups: ' + permissive.map((s) => s.sddl).join(' | '); }
    else if (restrictive.length) { accessState = 'sddl-restrictive'; summary = 'Restrictive SDDL string(s): ' + restrictive.map((s) => s.sddl).join(' | '); }
    else if (sdApis.length) { accessState = 'descriptor-applied'; summary = 'Security descriptor routines imported (' + sdApis.join(', ') + '); the descriptor contents are built in code and not visible as an SDDL string.'; }
    else if (kmdf && !createsDevice) { accessState = 'framework'; summary = 'KMDF device creation: WdfDeviceInitAssignSDDLString is a framework call, not an import; no SDDL string found.'; }
    else { accessState = 'none-visible'; summary = 'Plain IoCreateDevice, no SDDL string and no security descriptor routines: the device uses the default descriptor or one set by the INF file (not visible here).'; }
    const deviceAccess = { state: accessState, summary, sddl: strings.sddl, broad: permissive.flatMap((s) => s.broad), securityApis: sdApis };
    const device = {
      createsDevice, symbolicLink,
      names: strings.names.filter((n) => n.kind === 'device' || n.kind === 'dos-device' || n.kind === 'win32-device-path'),
      otherObjectNames: strings.names.filter((n) => !(n.kind === 'device' || n.kind === 'dos-device' || n.kind === 'win32-device-path')),
      secureCreationNote: 'IoCreateDeviceSecure is a macro for WdmlibIoCreateDeviceSecure, a static library linked into the driver: it never shows as an import. Its traces are ZwSetSecurityObject / SeCaptureSecurityDescriptor imports and an SDDL string.',
    };

    let instructions = null;
    try { instructions = scanPrivilegedInstructions(bytes, pe); } catch (e) { warnings.push('Instruction scan failed: ' + e.message); }
    let ioctls = [];
    try { ioctls = scanIoctlCandidates(bytes, pe); } catch (e) { warnings.push('IOCTL scan failed: ' + e.message); }

    let auth = null;
    try { auth = await parseAuthenticode(bytes, opts.now ? { now: opts.now } : {}); } catch (e) { warnings.push('Signature parsing failed: ' + (e && e.message ? e.message : String(e))); }
    const signing = signingFacts(auth);

    const vi = deep && deep.versionInfo && !deep.versionInfo.error ? deep.versionInfo : null;
    const versionInfo = vi ? {
      strings: vi.strings || {},
      fileVersion: vi.fixed ? vi.fixed.fileVersion : null,
      productVersion: vi.fixed ? vi.fixed.productVersion : null,
      fileType: vi.fixed ? vi.fixed.fileTypeName : null,
      fileSubtype: vi.fixed ? vi.fixed.fileSubtypeName : null,
    } : null;

    const result = {
      isDriver: true,
      confidence: detection.confidence,
      detection,
      file: {
        size: bytes.length,
        sha256: sha256Hex(bytes),
        format: pe.format,
        machine: pe.machineName,
        timeDateStamp: pe.timeDateStamp,
        timeDateStampIso: pe.timeDateStamp ? new Date(pe.timeDateStamp * 1000).toISOString() : null,
        subsystem: pe.subsystemName,
        imphash: computeImphash(pe.imports),
        checksum: deep && deep.checksum ? { header: deep.checksum.headerHex, computed: deep.checksum.computedHex, matches: deep.checksum.matches } : null,
        pdbPath: deep && Array.isArray(deep.debug) ? ((deep.debug.find((d) => d.decoded && d.decoded.pdbPath) || {}).decoded || {}).pdbPath || null : null,
      },
      versionInfo,
      signing,
      models: driverModels(importSet, dlls),
      kmdf,
      importModules: dlls,
      importCount: importList.length,
      importSet,
      capabilities,
      otherImports,
      strings,
      device,
      deviceAccess,
      instructions,
      ioctlCandidates: ioctls,
      sections: pe.sections.map((s) => ({ name: s.name, perm: s.perm, rawSize: s.rawSize, virtualSize: s.virtualSize, entropy: s.entropy })),
      warnings,
    };
    result.findings = buildFindings(result);
    result.importSet = [...importSet].sort();
    return result;
  } catch (e) {
    return { isDriver: false, reason: 'Analysis failed: ' + (e && e.message ? e.message : String(e)), error: true };
  }
}

// ---------------------------------------------------------------------------
// Report
// ---------------------------------------------------------------------------

function header(L, title) { L.push(title); L.push('='.repeat(60)); }
function sub(L, title) { L.push(''); L.push(title); L.push('-'.repeat(60)); }
const hx = (n) => '0x' + (n >>> 0).toString(16);
const pad = (s, n) => (String(s).length >= n ? String(s) + ' ' : String(s) + ' '.repeat(n - String(s).length));

function rate(v) { return v == null ? 'n/a' : v.toFixed(2) + ' per MB'; }

export function formatDriverReport(a) {
  const L = [];
  header(L, 'Kernel Driver Triage');
  if (!a.isDriver) {
    L.push('Result: NOT a kernel driver.');
    L.push('Reason:  ' + a.reason);
    for (const e of a.evidence || []) L.push('  for:     ' + e);
    for (const e of a.against || []) L.push('  against: ' + e);
    return L.join('\n');
  }
  const c = { high: 0, medium: 0, low: 0, info: 0 };
  for (const f of a.findings) c[f.severity]++;
  L.push('Result:       Windows kernel driver (confidence ' + a.confidence + ')');
  for (const e of a.detection.evidence) L.push('  evidence:   ' + e);
  for (const e of a.detection.against) L.push('  against:    ' + e);
  L.push('Format:       ' + a.file.format + ', ' + a.file.machine + ', ' + a.file.size + ' bytes');
  L.push('SHA-256:      ' + a.file.sha256);
  if (a.signing.authentihashSha256) L.push('Authentihash: ' + a.signing.authentihashSha256 + ' (SHA-256, what driver blocklists usually key on)');
  if (a.file.imphash) L.push('Imphash:      ' + a.file.imphash);
  L.push('Timestamp:    ' + (a.file.timeDateStampIso || '(zero)') + ' (header value, can be forged)');
  if (a.file.checksum) L.push('PE checksum:  header ' + a.file.checksum.header + ', computed ' + a.file.checksum.computed + (a.file.checksum.matches ? ' (matches)' : ' (DOES NOT match)'));
  if (a.file.pdbPath) L.push('PDB path:     ' + a.file.pdbPath);
  sub(L, 'Findings (' + a.findings.length + ': ' + c.high + ' high, ' + c.medium + ' medium, ' + c.low + ' low, ' + c.info + ' info)');
  if (!a.findings.length) L.push('No findings.');
  for (const f of a.findings) {
    L.push('');
    L.push('[' + f.severity.toUpperCase() + '] ' + f.title + (f.attack ? '  (ATT&CK ' + f.attack.id + ' ' + f.attack.name + ')' : ''));
    L.push('    ' + f.rationale);
    if (f.evidence.length) L.push('    Evidence: ' + f.evidence.join(', '));
  }

  sub(L, 'Who signed it');
  const sg = a.signing;
  if (!sg.available) L.push('Signature data not available: ' + sg.error);
  else if (!sg.signed) L.push('No embedded Authenticode signature (catalog signing, used for drivers shipped with Windows, is not visible in the file).');
  else {
    for (const s of sg.signatures) {
      L.push(s.path + ':');
      L.push('  Signer:        ' + (s.signer || '(unknown)'));
      if (s.signerSubject) L.push('  Subject:       ' + s.signerSubject);
      if (s.issuer) L.push('  Issuer:        ' + s.issuer);
      if (s.serial) L.push('  Serial:        ' + s.serial);
      L.push('  Valid:         ' + (s.notBefore || '?') + '  ->  ' + (s.notAfter || '?'));
      if (s.thumbprintSha1) L.push('  SHA-1 thumb:   ' + s.thumbprintSha1);
      L.push('  Digest:        ' + (s.digestAlgorithm || '?') + ', file digest ' + (s.fileDigestMatches === true ? 'MATCHES' : s.fileDigestMatches === false ? 'DOES NOT MATCH' : 'not checked') + ', signature ' + (s.signatureValid === true ? 'mathematically valid' : s.signatureValid === false ? 'INVALID' : 'not checked'));
      L.push('  Timestamp:     ' + (s.timestamp ? s.timestamp + ' (' + s.timestampKind + ')' : '(none)'));
      if (s.programName) L.push('  Program name:  ' + s.programName);
    }
    L.push('Microsoft hardware (WHQL / attestation) signature: ' + (sg.microsoftHardwareSigned ? 'yes' : 'no'));
    L.push('Cross-signing chain (legacy kernel-mode signing): ' + (sg.crossSigned ? 'yes' : 'no'));
    if (sg.crossSigned) L.push('  Since Windows 10 version 1607 with Secure Boot, new kernel drivers need a Microsoft signature; cross-signed drivers still load under legacy exceptions such as certificates issued before 29 July 2015.');
  }
  L.push('Not checked here: trust in the root store, revocation, and vulnerable-driver blocklists. Look up the SHA-256 and Authentihash above.');

  sub(L, 'Version information');
  if (!a.versionInfo) L.push('No version resource.');
  else {
    const s = a.versionInfo.strings;
    for (const k of ['CompanyName', 'ProductName', 'FileDescription', 'OriginalFilename', 'InternalName', 'FileVersion', 'ProductVersion', 'LegalCopyright']) if (s[k]) L.push(pad(k + ':', 18) + s[k]);
    for (const k of Object.keys(s)) if (!['CompanyName', 'ProductName', 'FileDescription', 'OriginalFilename', 'InternalName', 'FileVersion', 'ProductVersion', 'LegalCopyright'].includes(k)) L.push(pad(k + ':', 18) + s[k]);
    if (a.versionInfo.fileType) L.push(pad('File type:', 18) + a.versionInfo.fileType + (a.versionInfo.fileSubtype ? ' / ' + a.versionInfo.fileSubtype : ''));
    const signers = sg.signatures ? [...new Set(sg.signatures.map((x) => x.signer).filter(Boolean))] : [];
    if (s.CompanyName && signers.length) L.push('Compare CompanyName "' + s.CompanyName + '" with the signer(s): ' + signers.join('; '));
  }

  sub(L, 'Driver model');
  for (const m of a.models) L.push('- ' + m.name + (m.module ? ' [' + m.module + ']' : '') + (m.note ? ': ' + m.note : ''));
  L.push('Import modules: ' + a.importModules.join(', ') + ' (' + a.importCount + ' imports)');

  sub(L, 'Device and symbolic link names');
  L.push('Creates a device object: ' + (a.device.createsDevice ? 'yes' : 'no') + ';  creates a symbolic link: ' + (a.device.symbolicLink ? 'yes' : 'no'));
  if (!a.device.names.length) L.push('No device or DOS device names found in the strings.');
  for (const n of a.device.names) L.push('  ' + pad(n.kind, 18) + pad(n.encoding, 9) + pad(hx(n.offset), 10) + n.text);
  if (a.device.otherObjectNames.length) {
    L.push('Other object manager names:');
    for (const n of a.device.otherObjectNames) L.push('  ' + pad(n.kind, 18) + pad(n.encoding, 9) + pad(hx(n.offset), 10) + n.text);
  }

  sub(L, 'Device access control');
  L.push('State: ' + a.deviceAccess.state);
  L.push(a.deviceAccess.summary);
  for (const s of a.deviceAccess.sddl) {
    L.push('SDDL at ' + hx(s.offset) + ' (' + s.encoding + '): ' + s.sddl + (s.restrictive ? '  [restrictive]' : s.broad.length ? '  [grants broad groups]' : ''));
    for (const ace of s.aces) L.push('    ' + ace.raw + '  ' + (ace.type === 'A' ? 'allow' : ace.type === 'D' ? 'deny' : ace.type) + ' ' + ace.rights + ' to ' + ace.sidName);
  }
  L.push(a.device.secureCreationNote);

  sub(L, 'Imports by capability');
  if (!a.capabilities.length) L.push('No imports fall into the capability groups.');
  for (const g of a.capabilities) {
    L.push('');
    L.push('[' + g.title + ']');
    L.push('  ' + g.gives);
    for (const h of g.imports) {
      L.push('  ' + h.module + '!' + h.name + ' - ' + h.note);
      if (h.signature) {
        const from = h.signature.module && h.signature.module.toLowerCase() !== String(h.module).toLowerCase() ? ' (prototype from the ' + h.signature.module + ' entry' + (h.signature.matchedAs && h.signature.matchedAs !== 'exact' ? ', ' + h.signature.matchedAs : '') + ')' : '';
        L.push('      ' + h.signature.prototype + from + (h.signature.documented ? '' : '  [dataset source marks it undocumented]'));
      } else L.push('      (no prototype in the WinAPI dataset)');
    }
  }
  L.push('');
  L.push('Other imports (' + a.otherImports.length + '):');
  const byMod = new Map();
  for (const o of a.otherImports) { if (!byMod.has(o.module)) byMod.set(o.module, []); byMod.get(o.module).push(o.name); }
  for (const [m, list] of byMod) L.push('  ' + m + ': ' + list.join(', '));

  sub(L, 'Privileged-instruction scan (executable sections)');
  const ins = a.instructions;
  if (!ins) L.push('Not performed.');
  else {
    L.push('Scanned ' + ins.bytesScanned + ' bytes in ' + ins.sections.map((s) => s.name + ' (' + s.size + ')').join(', '));
    L.push(ins.caveat);
    L.push('Chance rates measured on ' + CHANCE_RATES.corpus + ':');
    for (const k of ['rdmsr', 'wrmsr', 'movFromCr', 'movToCr', 'cr8', 'portIo']) L.push('  ' + pad(k, 10) + 'raw ' + pad(rate(CHANCE_RATES[k].raw), 16) + 'with context ' + rate(CHANCE_RATES[k].context));
    const mb = ins.bytesScanned / 1048576;
    L.push('  (0.00 means no match in the corpus, i.e. below about 0.06 per MB.)');
    for (const k of ['rdmsr', 'wrmsr', 'movFromCr', 'movToCr', 'cr8', 'portIo']) {
      const p = ins.patterns[k];
      const exp = CHANCE_RATES[k].raw != null ? ' (expected by chance in this much code: about ' + (CHANCE_RATES[k].raw * mb).toFixed(2) + ' raw)' : '';
      L.push('');
      L.push(p.label + ' [' + p.bytes + ']: ' + (k === 'portIo' ? p.contextual + ' match(es) with a DX load before them or in a run of such matches' : p.count + ' raw, ' + p.contextual + ' with context') + exp);
      L.push('  Confidence: ' + (p.contextual ? 'medium (compiler context present, not disassembled)' : p.count ? 'low (byte pattern only)' : 'none found'));
      for (const h of p.hits) L.push('  ' + pad(hx(h.offset), 10) + 'rva ' + pad(hx(h.rva), 10) + pad(h.section, 9) + (h.register ? h.register + ' ' : '') + (h.context ? 'context: ' + h.why : 'no context'));
    }
    if (ins.idioms.length) {
      L.push('');
      L.push('Recognised sequences:');
      for (const i of ins.idioms) L.push('  ' + hx(i.offset) + ' ' + i.section + ': ' + i.kind);
    }
  }

  sub(L, 'IOCTL code candidates (heuristic)');
  L.push('cmp/sub immediates followed by a conditional jump, shaped like CTL_CODE values with device type 0x22 (FILE_DEVICE_UNKNOWN) or a clustered vendor type 0x8000-0xFFFF; such matches occur in user-mode code (no IOCTL dispatcher) at ' + rate(CHANCE_RATES.ioctl.context) + '. A compiler may turn a switch into subtractions or a jump table, so codes can be missing.');
  if (!a.ioctlCandidates.length) L.push('None found.');
  for (const x of a.ioctlCandidates) L.push('  ' + x.code + '  type ' + pad(x.deviceType, 7) + 'func ' + pad(x.function, 6) + pad(x.method, 18) + pad(x.access, 38) + 'x' + x.count + ' at ' + x.offsets.map(hx).join(', '));
  if (a.ioctlCandidates.some((x) => x.method === 'METHOD_NEITHER')) L.push('METHOD_NEITHER codes pass raw user pointers to the driver; they are the IOCTLs most often mishandled.');
  if (a.ioctlCandidates.some((x) => x.access === 'FILE_ANY_ACCESS')) L.push('FILE_ANY_ACCESS codes can be sent by anyone who can open the device, whatever access the handle has.');

  sub(L, 'Sections');
  for (const s of a.sections) L.push('  ' + pad(s.name, 10) + pad(s.perm, 5) + 'raw ' + pad(s.rawSize, 9) + 'virtual ' + pad(s.virtualSize, 9) + 'entropy ' + s.entropy.toFixed(2));

  if (a.warnings.length) {
    sub(L, 'Warnings');
    for (const w of a.warnings) L.push('  ' + w);
  }
  L.push('');
  L.push('Static, descriptive analysis of the file only. It does not show how the driver behaves at run time, which IOCTLs reach which routine, or whether a vulnerability exists.');
  return L.join('\n');
}

/** Report op: input is the catalogue string (hex, base64 or data URL). */
export async function driverTriageReport(input) {
  let bytes;
  try { bytes = toBytes(input); } catch (e) { return 'Error: could not decode input bytes: ' + e.message; }
  if (!bytes || bytes.length === 0) return 'Error: no input bytes supplied.';
  const a = await analyzeDriver(bytes);
  if (a.error) return 'Error: ' + a.reason;
  try { return formatDriverReport(a); } catch (e) { return 'Error: report formatting failed: ' + (e && e.message ? e.message : String(e)); }
}

export const OPS = guardOps([
  { id: 'driver_triage', name: 'Kernel Driver Triage', category: 'binary_analysis', func: driverTriageReport, params: [] },
]);
