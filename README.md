```text
Title: Toolstar TSDRVX64 MmMapIoSpace null dereference DoS

Vendor: ToolHouse Entwicklungs-KG
Vendor URL: 没有
Product: Toolstar Driver for 64 Bit Windows versions
Component: TSDRVX64-1.1.5.0.SYS
SHA-256: 9bf84b41789b3d5d5622732b5c4f5630da189ede2098b0ce166fcae331178377
MD5: 0412e9fd6ff7d41f599e878b22b8a9b7
SHA-1: fce89640ba51d0e53aea0540d6a18aca0cb8e3a3
Size: 28208 bytes
FileVersion: 1.1.5.0
ProductVersion: 1.1.5.0
OriginalFilename: TSDRVX64.SYS
Authenticode status: Not signed
Device: \\.\TSDRVX64

CVE:

Description:
TSDRVX64.SYS in ToolHouse Entwicklungs-KG Toolstar Driver for 64 Bit Windows versions 1.1.5.0 handles IOCTL 0x82002400 (METHOD_BUFFERED): the caller supplies a 32-bit physical address in a 4-byte buffer, the driver calls MmMapIoSpace with length 1 and MmNonCached, then dereferences the map result with *v6 and copies one byte back without testing that MmMapIoSpace succeeded. When mapping fails for an invalid physical address, the driver still dereferences a null map pointer and can bugcheck the host. IOCTL 0x82002500 and 0x82002600 follow the same pattern with map lengths 2 and 4; this note and the PoC focus on 0x82002400. This file is not Authenticode-signed. The same file hash is discussed separately for arbitrary physical-memory read on IOCTL 0x82002400, 0x82002500, and 0x82002600 in disclosure tsdrvx64-map; that issue is availability-neutral on tested addresses. This request is only for kernel crash via failed mapping on 0x82002400.

Access:
On 2026-11-28 on an isolated Windows 10 virtual machine, an administrator had already loaded this file and started kernel service TsdrvPoc. Local account aida-low belongs to Users and is not a member of Administrators. The PoC ran under that account, opened \\.\TSDRVX64, and sent IOCTL 0x82002400 with physical address 0xFFFFFFFF. Loading the driver still requires an administrator. Sending this IOCTL does not. Device security descriptor was not recorded on this run.

Result:
On the same isolated virtual machine, after IOCTL 0x82002400 with physical address 0xFFFFFFFF, the client log stopped after recording the send line, the remote control session timed out, and the guest IP address disappeared until the virtual machine was reset. That behavior is consistent with a bugcheck; no bugcheck code was captured. Using other physical addresses may return to user mode without crashing; the PoC documents that case in its log.

Suggested fix: after MmMapIoSpace, reject the IOCTL when the map pointer is null; do not dereference the mapping until mapping succeeds. Remove or restrict physical-memory IOCTLs on \\.\TSDRVX64.
```