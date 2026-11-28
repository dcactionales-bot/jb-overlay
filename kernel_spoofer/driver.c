/*
 * JB Kernel HWID Spoofer
 * disk serial IRP hook + SMBIOS physical memory patch
 * loads via kdmapper, stays resident for disk hook
 * cut by lil bro
 */

#include <ntddk.h>
#include <ntifs.h>
#include <windef.h>

/* ================================================================
   undocumented imports
   ================================================================ */

NTKERNELAPI NTSTATUS ObReferenceObjectByName(
    PUNICODE_STRING ObjectName,
    ULONG           Attributes,
    PACCESS_STATE   AccessState,
    ACCESS_MASK     DesiredAccess,
    POBJECT_TYPE    ObjectType,
    KPROCESSOR_MODE AccessMode,
    PVOID           ParseContext,
    PVOID          *Object
);

extern POBJECT_TYPE *IoDriverObjectType;

/* ================================================================
   storage / ATA structures (not in km headers)
   ================================================================ */

#define IOCTL_STORAGE_QUERY_PROPERTY  0x002D1400
#define IOCTL_ATA_PASS_THROUGH_EX    0x0004D02C
#define IOCTL_SMART_RCV_DRIVE_DATA   0x0007C088
#define IOCTL_SCSI_MINIPORT          0x0004D008

typedef enum _STORAGE_PROPERTY_ID {
    StorageDeviceProperty = 0,
    StorageAdapterProperty = 1
} STORAGE_PROPERTY_ID;

typedef enum _STORAGE_QUERY_TYPE {
    PropertyStandardQuery = 0
} STORAGE_QUERY_TYPE;

typedef struct _STORAGE_PROPERTY_QUERY {
    STORAGE_PROPERTY_ID  PropertyId;
    STORAGE_QUERY_TYPE   QueryType;
    UCHAR                AdditionalParameters[1];
} STORAGE_PROPERTY_QUERY, *PSTORAGE_PROPERTY_QUERY;

typedef struct _STORAGE_DEVICE_DESCRIPTOR {
    ULONG   Version;
    ULONG   Size;
    UCHAR   DeviceType;
    UCHAR   DeviceTypeModifier;
    BOOLEAN RemovableMedia;
    BOOLEAN CommandQueueing;
    ULONG   VendorIdOffset;
    ULONG   ProductIdOffset;
    ULONG   ProductRevisionOffset;
    ULONG   SerialNumberOffset;
    UCHAR   BusType;
    ULONG   RawPropertiesLength;
    UCHAR   RawDeviceProperties[1];
} STORAGE_DEVICE_DESCRIPTOR, *PSTORAGE_DEVICE_DESCRIPTOR;

#pragma pack(push, 1)
typedef struct _ATA_PASS_THROUGH_EX {
    USHORT    Length;
    USHORT    AtaFlags;
    UCHAR     PathId;
    UCHAR     TargetId;
    UCHAR     Lun;
    UCHAR     ReservedAsUchar;
    ULONG     DataTransferLength;
    ULONG     TimeOutValue;
    ULONG     ReservedAsUlong;
    ULONG_PTR DataBufferOffset;
    UCHAR     PreviousTaskFile[8];
    UCHAR     CurrentTaskFile[8];
} ATA_PASS_THROUGH_EX, *PATA_PASS_THROUGH_EX;

typedef struct _IDEREGS {
    UCHAR bFeaturesReg;
    UCHAR bSectorCountReg;
    UCHAR bSectorNumberReg;
    UCHAR bCylLowReg;
    UCHAR bCylHighReg;
    UCHAR bDriveHeadReg;
    UCHAR bCommandReg;
    UCHAR bReserved;
} IDEREGS, *PIDEREGS;

typedef struct _SENDCMDINPARAMS {
    ULONG   cBufferSize;
    IDEREGS irDriveRegs;
    UCHAR   bDriveNumber;
    UCHAR   bReserved[3];
    ULONG   dwReserved[4];
    UCHAR   bBuffer[1];
} SENDCMDINPARAMS, *PSENDCMDINPARAMS;

typedef struct _DRIVERSTATUS {
    UCHAR bDriverError;
    UCHAR bIDEError;
    UCHAR bReserved[2];
    ULONG dwReserved[2];
} DRIVERSTATUS, *PDRIVERSTATUS;

typedef struct _SENDCMDOUTPARAMS {
    ULONG       cBufferSize;
    DRIVERSTATUS DriverStatus;
    UCHAR       bBuffer[1];
} SENDCMDOUTPARAMS, *PSENDCMDOUTPARAMS;
#pragma pack(pop)

#define ATA_IDENTIFY_DEVICE  0xEC

/* ================================================================
   SMBIOS structures
   ================================================================ */

#pragma pack(push, 1)
typedef struct _SMBIOS_ENTRY {
    CHAR    Anchor[4];        /* _SM_ */
    UCHAR   Checksum;
    UCHAR   Length;
    UCHAR   MajorVersion;
    UCHAR   MinorVersion;
    USHORT  MaxStructSize;
    UCHAR   Revision;
    CHAR    Formatted[5];
    CHAR    DmiAnchor[5];     /* _DMI_ */
    UCHAR   DmiChecksum;
    USHORT  TableLength;
    ULONG   TableAddress;
    USHORT  NumberOfStructs;
    UCHAR   BCDRevision;
} SMBIOS_ENTRY, *PSMBIOS_ENTRY;

typedef struct _SMBIOS3_ENTRY {
    CHAR      Anchor[5];      /* _SM3_ */
    UCHAR     Checksum;
    UCHAR     Length;
    UCHAR     MajorVersion;
    UCHAR     MinorVersion;
    UCHAR     DocRev;
    UCHAR     Revision;
    UCHAR     Reserved;
    ULONG     MaxTableLength;
    ULONGLONG TableAddress;
} SMBIOS3_ENTRY, *PSMBIOS3_ENTRY;

typedef struct _SMBIOS_HEADER {
    UCHAR  Type;
    UCHAR  Length;
    USHORT Handle;
} SMBIOS_HEADER, *PSMBIOS_HEADER;
#pragma pack(pop)

/* ================================================================
   pool tag + globals
   ================================================================ */

#define TAG_JB 'JBSP'

static PDRIVER_DISPATCH g_OrigDisk    = NULL;
static PDRIVER_DISPATCH g_OrigPartmgr = NULL;

static CHAR  g_Serial[32]  = {0};   /* spoofed disk serial (ASCII)  */
static UCHAR g_UUID[16]    = {0};   /* spoofed SMBIOS system UUID   */
static CHAR  g_SmbSerial[24] = {0}; /* spoofed SMBIOS serial string */

static ULONG g_Seed = 0;

/* ================================================================
   PRNG — LCG, seeded from perf counter
   ================================================================ */

static ULONG RandNext(void)
{
    g_Seed = g_Seed * 1103515245u + 12345u;
    return (g_Seed >> 16) & 0x7FFF;
}

static void GenSerial(PCHAR buf, SIZE_T len)
{
    static const char set[] = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    SIZE_T i;
    for (i = 0; i < len; i++)
        buf[i] = set[RandNext() % 36];
    buf[len] = '\0';
}

static void GenUUID(PUCHAR uuid)
{
    int i;
    for (i = 0; i < 16; i++)
        uuid[i] = (UCHAR)(RandNext() & 0xFF);
    uuid[6] = (uuid[6] & 0x0F) | 0x40;   /* version 4 */
    uuid[8] = (uuid[8] & 0x3F) | 0x80;   /* variant 1 */
}

/* ================================================================
   hook context — chains old completion routine
   ================================================================ */

typedef struct _HOOK_CTX {
    PIO_COMPLETION_ROUTINE OldRoutine;
    PVOID                  OldContext;
    UCHAR                  OldControl;
    ULONG                  Ioctl;
} HOOK_CTX, *PHOOK_CTX;

/* ================================================================
   spoofing helpers
   ================================================================ */

/* overwrite in-place, ATA byte-swapped pairs */
static void SpoofATASerial(PCHAR dest, SIZE_T len)
{
    SIZE_T i;
    for (i = 0; i + 1 < len; i += 2) {
        dest[i]     = g_Serial[i + 1 < 20 ? i + 1 : 0];
        dest[i + 1] = g_Serial[i < 20 ? i : 0];
    }
}

/* overwrite storage descriptor serial */
static void SpoofDescriptorSerial(PSTORAGE_DEVICE_DESCRIPTOR desc)
{
    PCHAR serial;
    SIZE_T len, copy;
    if (!desc || !desc->SerialNumberOffset || desc->SerialNumberOffset >= desc->Size)
        return;
    serial = (PCHAR)desc + desc->SerialNumberOffset;
    len = 0;
    while (serial[len] && (desc->SerialNumberOffset + len) < desc->Size)
        len++;
    if (len == 0)
        return;
    copy = len < 20 ? len : 20;
    RtlCopyMemory(serial, g_Serial, copy);
}

/* ================================================================
   IRP completion routine — fires after real handler
   ================================================================ */

static NTSTATUS HookCompletion(
    PDEVICE_OBJECT DeviceObject,
    PIRP           Irp,
    PVOID          Context)
{
    PHOOK_CTX ctx = (PHOOK_CTX)Context;
    UNREFERENCED_PARAMETER(DeviceObject);

    if (NT_SUCCESS(Irp->IoStatus.Status) && Irp->AssociatedIrp.SystemBuffer) {
        switch (ctx->Ioctl) {

        case IOCTL_STORAGE_QUERY_PROPERTY: {
            PSTORAGE_DEVICE_DESCRIPTOR desc =
                (PSTORAGE_DEVICE_DESCRIPTOR)Irp->AssociatedIrp.SystemBuffer;
            SpoofDescriptorSerial(desc);
            break;
        }

        case IOCTL_ATA_PASS_THROUGH_EX: {
            PATA_PASS_THROUGH_EX ata =
                (PATA_PASS_THROUGH_EX)Irp->AssociatedIrp.SystemBuffer;
            if (ata->DataBufferOffset && ata->DataTransferLength >= 512) {
                PUCHAR identify = (PUCHAR)ata + ata->DataBufferOffset;
                SpoofATASerial((PCHAR)(identify + 20), 20);
            }
            break;
        }

        case IOCTL_SMART_RCV_DRIVE_DATA: {
            PSENDCMDOUTPARAMS out =
                (PSENDCMDOUTPARAMS)Irp->AssociatedIrp.SystemBuffer;
            if (out->cBufferSize >= 512) {
                SpoofATASerial((PCHAR)(out->bBuffer + 20), 20);
            }
            break;
        }

        default:
            break;
        }
    }

    /* chain old completion if one was set */
    if (ctx->OldRoutine &&
        ((ctx->OldControl & SL_INVOKE_ON_SUCCESS)  && NT_SUCCESS(Irp->IoStatus.Status) ||
         (ctx->OldControl & SL_INVOKE_ON_ERROR)    && !NT_SUCCESS(Irp->IoStatus.Status) ||
         (ctx->OldControl & SL_INVOKE_ON_CANCEL)   && Irp->Cancel))
    {
        NTSTATUS st;
        PIO_COMPLETION_ROUTINE oldR = ctx->OldRoutine;
        PVOID oldC = ctx->OldContext;
        ExFreePoolWithTag(ctx, TAG_JB);
        st = oldR(DeviceObject, Irp, oldC);
        return st;
    }

    if (Irp->PendingReturned)
        IoMarkIrpPending(Irp);

    ExFreePoolWithTag(ctx, TAG_JB);
    return STATUS_SUCCESS;
}

/* ================================================================
   common dispatch hook — used for disk.sys and partmgr
   ================================================================ */

static NTSTATUS CommonHook(
    PDEVICE_OBJECT  DeviceObject,
    PIRP            Irp,
    PDRIVER_DISPATCH OrigHandler)
{
    PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(Irp);
    ULONG ioctl = stack->Parameters.DeviceIoControl.IoControlCode;
    BOOLEAN hook = FALSE;

    if (ioctl == IOCTL_STORAGE_QUERY_PROPERTY && Irp->AssociatedIrp.SystemBuffer) {
        PSTORAGE_PROPERTY_QUERY q = (PSTORAGE_PROPERTY_QUERY)Irp->AssociatedIrp.SystemBuffer;
        if (q->PropertyId == StorageDeviceProperty && q->QueryType == PropertyStandardQuery)
            hook = TRUE;
    }
    else if (ioctl == IOCTL_ATA_PASS_THROUGH_EX && Irp->AssociatedIrp.SystemBuffer) {
        PATA_PASS_THROUGH_EX ata = (PATA_PASS_THROUGH_EX)Irp->AssociatedIrp.SystemBuffer;
        if (ata->CurrentTaskFile[6] == ATA_IDENTIFY_DEVICE)
            hook = TRUE;
    }
    else if (ioctl == IOCTL_SMART_RCV_DRIVE_DATA && Irp->AssociatedIrp.SystemBuffer) {
        PSENDCMDINPARAMS in = (PSENDCMDINPARAMS)Irp->AssociatedIrp.SystemBuffer;
        if (in->irDriveRegs.bCommandReg == ATA_IDENTIFY_DEVICE)
            hook = TRUE;
    }

    if (hook) {
        PHOOK_CTX ctx = (PHOOK_CTX)ExAllocatePoolWithTag(NonPagedPool, sizeof(HOOK_CTX), TAG_JB);
        if (ctx) {
            /* save existing completion (if any) so we can chain */
            ctx->OldRoutine = stack->CompletionRoutine;
            ctx->OldContext = stack->Context;
            ctx->OldControl = stack->Control;
            ctx->Ioctl      = ioctl;

            /* install ours */
            stack->CompletionRoutine = HookCompletion;
            stack->Context           = ctx;
            stack->Control           = SL_INVOKE_ON_SUCCESS | SL_INVOKE_ON_ERROR | SL_INVOKE_ON_CANCEL;
        }
    }

    return OrigHandler(DeviceObject, Irp);
}

/* per-driver wrappers */

static NTSTATUS DiskHook(PDEVICE_OBJECT dev, PIRP irp)
{
    return CommonHook(dev, irp, g_OrigDisk);
}

static NTSTATUS PartmgrHook(PDEVICE_OBJECT dev, PIRP irp)
{
    return CommonHook(dev, irp, g_OrigPartmgr);
}

/* ================================================================
   install disk hooks
   ================================================================ */

static NTSTATUS HookDriver(
    const WCHAR     *name,
    PDRIVER_DISPATCH  hookFn,
    PDRIVER_DISPATCH *origOut)
{
    UNICODE_STRING  uName;
    PDRIVER_OBJECT  drvObj = NULL;
    NTSTATUS        st;

    RtlInitUnicodeString(&uName, name);
    st = ObReferenceObjectByName(
        &uName, OBJ_CASE_INSENSITIVE, NULL, 0,
        *IoDriverObjectType, KernelMode, NULL, (PVOID *)&drvObj);

    if (!NT_SUCCESS(st))
        return st;

    *origOut = (PDRIVER_DISPATCH)InterlockedExchangePointer(
        (PVOID *)&drvObj->MajorFunction[IRP_MJ_DEVICE_CONTROL],
        (PVOID)hookFn);

    ObDereferenceObject(drvObj);
    return STATUS_SUCCESS;
}

static void InstallDiskHooks(void)
{
    NTSTATUS st;

    st = HookDriver(L"\\Driver\\Disk", DiskHook, &g_OrigDisk);
    DbgPrint("[jb] disk.sys hook: 0x%08X\n", st);

    st = HookDriver(L"\\Driver\\partmgr", PartmgrHook, &g_OrigPartmgr);
    DbgPrint("[jb] partmgr hook:  0x%08X\n", st);
}

/* ================================================================
   SMBIOS patcher — scan physical memory, modify tables 1-3
   ================================================================ */

/* randomize a null-terminated string in-place, keep length */
static void SpoofSmbString(PCHAR str)
{
    static const char set[] = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    while (*str) {
        if (*str != ' ' && *str != '-')
            *str = set[RandNext() % 36];
        str++;
    }
}

/* get Nth string from SMBIOS string table (1-indexed) */
static PCHAR GetSmbString(PCHAR stringArea, UCHAR index)
{
    UCHAR cur = 1;
    if (index == 0)
        return NULL;
    while (cur < index) {
        while (*stringArea) stringArea++;
        stringArea++;
        if (*stringArea == 0) return NULL; /* double null = end */
        cur++;
    }
    return stringArea;
}

/* advance past a table's string area */
static PCHAR AdvancePastStrings(PSMBIOS_HEADER hdr)
{
    PCHAR p = (PCHAR)hdr + hdr->Length;
    /* walk null-terminated strings, end on double-null */
    while (!(p[0] == 0 && p[1] == 0))
        p++;
    return p + 2;
}

static void PatchSmbiosTables(PVOID tableBase, ULONG tableLength)
{
    PCHAR current = (PCHAR)tableBase;
    PCHAR end     = current + tableLength;

    while (current + sizeof(SMBIOS_HEADER) <= end) {
        PSMBIOS_HEADER hdr = (PSMBIOS_HEADER)current;
        PCHAR          strings;
        PCHAR          nextEntry;

        if (hdr->Type == 127) /* end-of-table */
            break;
        if (hdr->Length < sizeof(SMBIOS_HEADER))
            break;
        if (current + hdr->Length > end)
            break;

        strings   = current + hdr->Length;
        nextEntry = AdvancePastStrings(hdr);
        if (nextEntry > end)
            break;

        switch (hdr->Type) {
        case 1: /* System Information */
            if (hdr->Length >= 0x19) {
                UCHAR serialIdx = *((PUCHAR)current + 0x07);
                PCHAR s = GetSmbString(strings, serialIdx);
                if (s) SpoofSmbString(s);
                /* UUID at offset 0x08, 16 bytes */
                RtlCopyMemory((PUCHAR)current + 0x08, g_UUID, 16);
            }
            break;

        case 2: /* Baseboard */
            if (hdr->Length >= 0x09) {
                UCHAR serialIdx = *((PUCHAR)current + 0x07);
                PCHAR s = GetSmbString(strings, serialIdx);
                if (s) SpoofSmbString(s);
            }
            break;

        case 3: /* Chassis */
            if (hdr->Length >= 0x0D) {
                UCHAR serialIdx = *((PUCHAR)current + 0x07);
                PCHAR s = GetSmbString(strings, serialIdx);
                if (s) SpoofSmbString(s);
            }
            break;
        }

        current = nextEntry;
    }
}

static NTSTATUS SpoofSMBIOS(void)
{
    PHYSICAL_ADDRESS scanBase;
    PVOID            mapped;
    ULONG            offset;

    /* scan legacy BIOS area F0000-FFFFF for _SM_ or _SM3_ */
    scanBase.QuadPart = 0xF0000;
    mapped = MmMapIoSpace(scanBase, 0x10000, MmNonCached);
    if (!mapped) {
        DbgPrint("[jb] smbios: cannot map F0000\n");
        return STATUS_UNSUCCESSFUL;
    }

    for (offset = 0; offset < 0x10000 - 32; offset += 16) {
        PCHAR p = (PCHAR)mapped + offset;

        /* SMBIOS 2.x */
        if (p[0] == '_' && p[1] == 'S' && p[2] == 'M' && p[3] == '_') {
            PSMBIOS_ENTRY ep = (PSMBIOS_ENTRY)p;
            PHYSICAL_ADDRESS tAddr;
            PVOID tMapped;

            tAddr.QuadPart = ep->TableAddress;
            MmUnmapIoSpace(mapped, 0x10000);

            tMapped = MmMapIoSpace(tAddr, ep->TableLength, MmNonCached);
            if (!tMapped) {
                DbgPrint("[jb] smbios: cannot map table at %08X\n", ep->TableAddress);
                return STATUS_UNSUCCESSFUL;
            }

            DbgPrint("[jb] smbios 2.x: table at %08X len %u\n",
                     ep->TableAddress, ep->TableLength);
            PatchSmbiosTables(tMapped, ep->TableLength);
            MmUnmapIoSpace(tMapped, ep->TableLength);
            return STATUS_SUCCESS;
        }

        /* SMBIOS 3.0 */
        if (p[0] == '_' && p[1] == 'S' && p[2] == 'M' && p[3] == '3' && p[4] == '_') {
            PSMBIOS3_ENTRY ep3 = (PSMBIOS3_ENTRY)p;
            PHYSICAL_ADDRESS tAddr;
            PVOID tMapped;
            ULONG mapLen;

            tAddr.QuadPart = ep3->TableAddress;
            mapLen = ep3->MaxTableLength;
            MmUnmapIoSpace(mapped, 0x10000);

            tMapped = MmMapIoSpace(tAddr, mapLen, MmNonCached);
            if (!tMapped) {
                DbgPrint("[jb] smbios3: cannot map table\n");
                return STATUS_UNSUCCESSFUL;
            }

            DbgPrint("[jb] smbios 3.0: table at %llX len %u\n",
                     ep3->TableAddress, mapLen);
            PatchSmbiosTables(tMapped, mapLen);
            MmUnmapIoSpace(tMapped, mapLen);
            return STATUS_SUCCESS;
        }
    }

    MmUnmapIoSpace(mapped, 0x10000);
    DbgPrint("[jb] smbios: entry point not found (pure UEFI?)\n");
    return STATUS_NOT_FOUND;
}

/* ================================================================
   SMBIOS registry cache — patch the Windows cached copy too
   ================================================================ */

static void PatchSmbiosRegistry(void)
{
    UNICODE_STRING  keyPath;
    UNICODE_STRING  valueName;
    OBJECT_ATTRIBUTES oa;
    HANDLE          hKey = NULL;
    NTSTATUS        st;
    ULONG           resultLen = 0;
    PKEY_VALUE_PARTIAL_INFORMATION info = NULL;

    RtlInitUnicodeString(&keyPath,
        L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Services\\mssmbios\\Data");
    InitializeObjectAttributes(&oa, &keyPath, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);

    st = ZwOpenKey(&hKey, KEY_READ | KEY_WRITE, &oa);
    if (!NT_SUCCESS(st)) {
        DbgPrint("[jb] smbios registry: open failed 0x%08X\n", st);
        return;
    }

    RtlInitUnicodeString(&valueName, L"SMBiosData");
    /* query size first */
    ZwQueryValueKey(hKey, &valueName, KeyValuePartialInformation, NULL, 0, &resultLen);
    if (resultLen == 0) { ZwClose(hKey); return; }

    info = (PKEY_VALUE_PARTIAL_INFORMATION)ExAllocatePoolWithTag(NonPagedPool, resultLen, TAG_JB);
    if (!info) { ZwClose(hKey); return; }

    st = ZwQueryValueKey(hKey, &valueName, KeyValuePartialInformation, info, resultLen, &resultLen);
    if (NT_SUCCESS(st) && info->DataLength > 8) {
        /* SMBiosData starts with 8-byte header, then raw SMBIOS tables */
        PUCHAR data = info->Data;
        ULONG  dataLen = info->DataLength;
        if (dataLen > 8) {
            PatchSmbiosTables(data + 8, dataLen - 8);
            /* write back */
            st = ZwSetValueKey(hKey, &valueName, 0, info->Type, info->Data, info->DataLength);
            DbgPrint("[jb] smbios registry: patch %s\n", NT_SUCCESS(st) ? "OK" : "FAIL");
        }
    }

    ExFreePoolWithTag(info, TAG_JB);
    ZwClose(hKey);
}

/* ================================================================
   DriverEntry
   ================================================================ */

NTSTATUS DriverEntry(
    PDRIVER_OBJECT  DriverObject,
    PUNICODE_STRING RegistryPath)
{
    LARGE_INTEGER counter;

    UNREFERENCED_PARAMETER(DriverObject);
    UNREFERENCED_PARAMETER(RegistryPath);

    DbgPrint("[jb] kernel spoofer loading\n");

    /* seed PRNG from perf counter */
    counter = KeQueryPerformanceCounter(NULL);
    g_Seed  = (ULONG)(counter.LowPart ^ counter.HighPart ^ 0xDEAD);

    /* generate spoofed identifiers */
    GenSerial(g_Serial, 20);
    GenSerial(g_SmbSerial, 16);
    GenUUID(g_UUID);

    DbgPrint("[jb] spoofed disk serial: %s\n", g_Serial);

    /* 1. hook disk drivers for serial queries */
    InstallDiskHooks();

    /* 2. patch SMBIOS in physical memory */
    SpoofSMBIOS();

    /* 3. patch SMBIOS registry cache */
    PatchSmbiosRegistry();

    DbgPrint("[jb] kernel spoofer active — reboot to restore originals\n");
    return STATUS_SUCCESS;
}
