windows_link::link!("advapi32.dll" "system" fn AddAccessAllowedAce(pacl : PACL, dwacerevision : DWORD, accessmask : DWORD, psid : PSID) -> BOOL);
windows_link::link!("advapi32.dll" "system" fn AddAccessAllowedAceEx(pacl : PACL, dwacerevision : DWORD, aceflags : DWORD, accessmask : DWORD, psid : PSID) -> BOOL);
windows_link::link!("advapi32.dll" "system" fn CopySid(ndestinationsidlength : DWORD, pdestinationsid : PSID, psourcesid : PSID) -> BOOL);
windows_link::link!("advapi32.dll" "system" fn CreateWellKnownSid(wellknownsidtype : WELL_KNOWN_SID_TYPE, domainsid : PSID, psid : PSID, cbsid : *mut DWORD) -> BOOL);
windows_link::link!("kernel32.dll" "system" fn DeviceIoControl(hdevice : HANDLE, dwiocontrolcode : DWORD, lpinbuffer : LPVOID, ninbuffersize : DWORD, lpoutbuffer : LPVOID, noutbuffersize : DWORD, lpbytesreturned : LPDWORD, lpoverlapped : LPOVERLAPPED) -> BOOL);
windows_link::link!("advapi32.dll" "system" fn EqualSid(psid1 : PSID, psid2 : PSID) -> BOOL);
windows_link::link!("kernel32.dll" "system" fn FlushFileBuffers(hfile : HANDLE) -> BOOL);
windows_link::link!("advapi32.dll" "system" fn GetAce(pacl : PACL, dwaceindex : DWORD, pace : *mut LPVOID) -> BOOL);
windows_link::link!("advapi32.dll" "system" fn GetAclInformation(pacl : PACL, paclinformation : LPVOID, naclinformationlength : DWORD, dwaclinformationclass : ACL_INFORMATION_CLASS) -> BOOL);
windows_link::link!("kernel32.dll" "system" fn GetCurrentProcess() -> HANDLE);
windows_link::link!("kernel32.dll" "system" fn GetFileInformationByHandleEx(hfile : HANDLE, fileinformationclass : FILE_INFO_BY_HANDLE_CLASS, lpfileinformation : LPVOID, dwbuffersize : DWORD) -> BOOL);
windows_link::link!("kernel32.dll" "system" fn GetFileType(hfile : HANDLE) -> DWORD);
windows_link::link!("kernel32.dll" "system" fn GetHandleInformation(hobject : HANDLE, lpdwflags : LPDWORD) -> BOOL);
windows_link::link!("advapi32.dll" "system" fn GetLengthSid(psid : PSID) -> DWORD);
windows_link::link!("advapi32.dll" "system" fn GetSecurityDescriptorControl(psecuritydescriptor : PSECURITY_DESCRIPTOR, pcontrol : PSECURITY_DESCRIPTOR_CONTROL, lpdwrevision : LPDWORD) -> BOOL);
windows_link::link!("advapi32.dll" "system" fn GetSecurityInfo(handle : HANDLE, objecttype : SE_OBJECT_TYPE, securityinfo : SECURITY_INFORMATION, ppsidowner : *mut PSID, ppsidgroup : *mut PSID, ppdacl : *mut PACL, ppsacl : *mut PACL, ppsecuritydescriptor : *mut PSECURITY_DESCRIPTOR) -> DWORD);
windows_link::link!("advapi32.dll" "system" fn GetSidLengthRequired(nsubauthoritycount : UCHAR) -> DWORD);
windows_link::link!("advapi32.dll" "system" fn GetTokenInformation(tokenhandle : HANDLE, tokeninformationclass : TOKEN_INFORMATION_CLASS, tokeninformation : LPVOID, tokeninformationlength : DWORD, returnlength : PDWORD) -> BOOL);
windows_link::link!("kernel32.dll" "system" fn GetVolumeInformationByHandleW(hfile : HANDLE, lpvolumenamebuffer : PWSTR, nvolumenamesize : DWORD, lpvolumeserialnumber : LPDWORD, lpmaximumcomponentlength : LPDWORD, lpfilesystemflags : LPDWORD, lpfilesystemnamebuffer : PWSTR, nfilesystemnamesize : DWORD) -> BOOL);
windows_link::link!("advapi32.dll" "system" fn InitializeAcl(pacl : PACL, nacllength : DWORD, dwaclrevision : DWORD) -> BOOL);
windows_link::link!("advapi32.dll" "system" fn InitializeSecurityDescriptor(psecuritydescriptor : PSECURITY_DESCRIPTOR, dwrevision : DWORD) -> BOOL);
windows_link::link!("advapi32.dll" "system" fn IsValidAcl(pacl : PACL) -> BOOL);
windows_link::link!("advapi32.dll" "system" fn IsValidSid(psid : PSID) -> BOOL);
windows_link::link!("kernel32.dll" "system" fn LocalFree(hmem : HLOCAL) -> HLOCAL);
windows_link::link!("ntdll.dll" "system" fn NtCreateFile(filehandle : PHANDLE, desiredaccess : ACCESS_MASK, objectattributes : POBJECT_ATTRIBUTES, iostatusblock : PIO_STATUS_BLOCK, allocationsize : PLARGE_INTEGER, fileattributes : ULONG, shareaccess : ULONG, createdisposition : ULONG, createoptions : ULONG, eabuffer : PVOID, ealength : ULONG) -> NTSTATUS);
windows_link::link!("ntdll.dll" "system" fn NtQueryDirectoryFile(filehandle : HANDLE, event : HANDLE, apcroutine : PIO_APC_ROUTINE, apccontext : PVOID, iostatusblock : PIO_STATUS_BLOCK, fileinformation : PVOID, length : ULONG, fileinformationclass : FILE_INFORMATION_CLASS, returnsingleentry : BOOLEAN, filename : PUNICODE_STRING, restartscan : BOOLEAN) -> NTSTATUS);
windows_link::link!("ntdll.dll" "system" fn NtSetInformationFile(filehandle : HANDLE, iostatusblock : PIO_STATUS_BLOCK, fileinformation : PVOID, length : ULONG, fileinformationclass : FILE_INFORMATION_CLASS) -> NTSTATUS);
windows_link::link!("advapi32.dll" "system" fn OpenProcessToken(processhandle : HANDLE, desiredaccess : DWORD, tokenhandle : PHANDLE) -> BOOL);
windows_link::link!("ntdll.dll" "system" fn RtlNtStatusToDosError(status : NTSTATUS) -> ULONG);
windows_link::link!("kernel32.dll" "system" fn SetFileInformationByHandle(hfile : HANDLE, fileinformationclass : FILE_INFO_BY_HANDLE_CLASS, lpfileinformation : LPVOID, dwbuffersize : DWORD) -> BOOL);
windows_link::link!("advapi32.dll" "system" fn SetSecurityDescriptorControl(psecuritydescriptor : PSECURITY_DESCRIPTOR, controlbitsofinterest : SECURITY_DESCRIPTOR_CONTROL, controlbitstoset : SECURITY_DESCRIPTOR_CONTROL) -> BOOL);
windows_link::link!("advapi32.dll" "system" fn SetSecurityDescriptorDacl(psecuritydescriptor : PSECURITY_DESCRIPTOR, bdaclpresent : BOOL, pdacl : PACL, bdacldefaulted : BOOL) -> BOOL);
windows_link::link!("advapi32.dll" "system" fn SetSecurityDescriptorOwner(psecuritydescriptor : PSECURITY_DESCRIPTOR, powner : PSID, bownerdefaulted : BOOL) -> BOOL);
windows_link::link!("advapi32.dll" "system" fn SetSecurityInfo(handle : HANDLE, objecttype : SE_OBJECT_TYPE, securityinfo : SECURITY_INFORMATION, psidowner : PSID, psidgroup : PSID, pdacl : PACL, psacl : PACL) -> DWORD);
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct ACCESS_ALLOWED_ACE {
    pub Header: ACE_HEADER,
    pub Mask: ACCESS_MASK,
    pub SidStart: DWORD,
}
pub const ACCESS_ALLOWED_ACE_TYPE: i32 = 0;
pub type ACCESS_MASK = u32;
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct ACE_HEADER {
    pub AceType: BYTE,
    pub AceFlags: BYTE,
    pub AceSize: WORD,
}
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct ACL {
    pub AclRevision: BYTE,
    pub Sbz1: BYTE,
    pub AclSize: WORD,
    pub AceCount: WORD,
    pub Sbz2: WORD,
}
pub type ACL_INFORMATION_CLASS = i32;
pub const ACL_REVISION: i32 = 2;
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct ACL_SIZE_INFORMATION {
    pub AceCount: DWORD,
    pub AclBytesInUse: DWORD,
    pub AclBytesFree: DWORD,
}
pub const AclSizeInformation: ACL_INFORMATION_CLASS = 2;
pub type BOOL = i32;
pub type BOOLEAN = u8;
pub type BYTE = u8;
pub const CONTAINER_INHERIT_ACE: i32 = 2;
pub const DACL_SECURITY_INFORMATION: i32 = 4;
pub const DELETE: i32 = 65536;
pub type DWORD = u32;
pub const FILE_ALL_ACCESS: i32 = 2032127;
pub const FILE_ATTRIBUTE_DIRECTORY: i32 = 16;
pub const FILE_ATTRIBUTE_NORMAL: i32 = 128;
pub const FILE_ATTRIBUTE_REPARSE_POINT: i32 = 1024;
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct FILE_ATTRIBUTE_TAG_INFO {
    pub FileAttributes: DWORD,
    pub ReparseTag: DWORD,
}
pub const FILE_CREATE: i32 = 2;
pub const FILE_DIRECTORY_FILE: i32 = 1;
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct FILE_DISPOSITION_INFO {
    pub DeleteFile: BOOLEAN,
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FILE_ID_128 {
    pub Identifier: [BYTE; 16],
}
impl Default for FILE_ID_128 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct FILE_ID_INFO {
    pub VolumeSerialNumber: ULONGLONG,
    pub FileId: FILE_ID_128,
}
pub type FILE_INFORMATION_CLASS = i32;
pub type FILE_INFO_BY_HANDLE_CLASS = i32;
pub const FILE_LIST_DIRECTORY: i32 = 1;
#[repr(C)]
#[derive(Clone, Copy)]
pub struct FILE_NAMES_INFORMATION {
    pub NextEntryOffset: ULONG,
    pub FileIndex: ULONG,
    pub FileNameLength: ULONG,
    pub FileName: [WCHAR; 1],
}
impl Default for FILE_NAMES_INFORMATION {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
pub const FILE_NON_DIRECTORY_FILE: i32 = 64;
pub const FILE_OPEN: i32 = 1;
pub const FILE_OPEN_IF: i32 = 3;
pub const FILE_OPEN_REPARSE_POINT: i32 = 2097152;
pub const FILE_PERSISTENT_ACLS: i32 = 8;
pub const FILE_READ_ATTRIBUTES: i32 = 128;
pub const FILE_READ_DATA: i32 = 1;
#[repr(C)]
#[derive(Clone, Copy)]
pub struct FILE_RENAME_INFORMATION {
    pub Anonymous: FILE_RENAME_INFORMATION_0,
    pub RootDirectory: HANDLE,
    pub FileNameLength: ULONG,
    pub FileName: [WCHAR; 1],
}
impl Default for FILE_RENAME_INFORMATION {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy)]
pub union FILE_RENAME_INFORMATION_0 {
    pub ReplaceIfExists: BOOLEAN,
    pub Flags: ULONG,
}
impl Default for FILE_RENAME_INFORMATION_0 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
pub const FILE_RENAME_POSIX_SEMANTICS: i32 = 2;
pub const FILE_RENAME_REPLACE_IF_EXISTS: i32 = 1;
pub const FILE_SHARE_DELETE: i32 = 4;
pub const FILE_SHARE_READ: i32 = 1;
pub const FILE_SHARE_WRITE: i32 = 2;
#[repr(C)]
#[derive(Clone, Copy)]
pub struct FILE_STANDARD_INFO {
    pub AllocationSize: LARGE_INTEGER,
    pub EndOfFile: LARGE_INTEGER,
    pub NumberOfLinks: DWORD,
    pub DeletePending: BOOLEAN,
    pub Directory: BOOLEAN,
}
impl Default for FILE_STANDARD_INFO {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
pub const FILE_SYNCHRONOUS_IO_NONALERT: i32 = 32;
pub const FILE_TYPE_DISK: i32 = 1;
pub const FILE_WRITE_DATA: i32 = 2;
pub const FSCTL_SET_REPARSE_POINT: i32 = 589988;
pub const FileAttributeTagInfo: FILE_INFO_BY_HANDLE_CLASS = 9;
pub const FileDispositionInfo: FILE_INFO_BY_HANDLE_CLASS = 4;
pub const FileIdInfo: FILE_INFO_BY_HANDLE_CLASS = 18;
pub const FileNamesInformation: FILE_INFORMATION_CLASS = 12;
pub const FileRenameInformation: FILE_INFORMATION_CLASS = 10;
pub const FileRenameInformationEx: FILE_INFORMATION_CLASS = 65;
pub const FileStandardInfo: FILE_INFO_BY_HANDLE_CLASS = 1;
pub type HANDLE = *mut core::ffi::c_void;
pub const HANDLE_FLAG_INHERIT: i32 = 1;
pub type HLOCAL = *mut core::ffi::c_void;
pub const IO_REPARSE_TAG_MOUNT_POINT: u32 = 2684354563;
#[repr(C)]
#[derive(Clone, Copy)]
pub struct IO_STATUS_BLOCK {
    pub Anonymous: IO_STATUS_BLOCK_0,
    pub Information: ULONG_PTR,
}
impl Default for IO_STATUS_BLOCK {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy)]
pub union IO_STATUS_BLOCK_0 {
    pub Status: NTSTATUS,
    pub Pointer: PVOID,
}
impl Default for IO_STATUS_BLOCK_0 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy)]
pub union LARGE_INTEGER {
    pub Anonymous: LARGE_INTEGER_0,
    pub u: LARGE_INTEGER_1,
    pub QuadPart: LONGLONG,
}
impl Default for LARGE_INTEGER {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct LARGE_INTEGER_0 {
    pub LowPart: DWORD,
    pub HighPart: LONG,
}
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct LARGE_INTEGER_1 {
    pub LowPart: DWORD,
    pub HighPart: LONG,
}
pub type LONG = i32;
pub type LONGLONG = i64;
pub type LPDWORD = *mut u32;
pub type LPOVERLAPPED = *mut OVERLAPPED;
pub type LPVOID = *mut core::ffi::c_void;
pub type NTSTATUS = i32;
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OBJECT_ATTRIBUTES {
    pub Length: ULONG,
    pub RootDirectory: HANDLE,
    pub ObjectName: PUNICODE_STRING,
    pub Attributes: ULONG,
    pub SecurityDescriptor: PVOID,
    pub SecurityQualityOfService: PVOID,
}
impl Default for OBJECT_ATTRIBUTES {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
pub const OBJECT_INHERIT_ACE: i32 = 1;
pub const OBJ_CASE_INSENSITIVE: i32 = 64;
pub const OBJ_DONT_REPARSE: i32 = 4096;
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OVERLAPPED {
    pub Internal: ULONG_PTR,
    pub InternalHigh: ULONG_PTR,
    pub Anonymous: OVERLAPPED_0,
    pub hEvent: HANDLE,
}
impl Default for OVERLAPPED {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy)]
pub union OVERLAPPED_0 {
    pub Anonymous: OVERLAPPED_0_0,
    pub Pointer: PVOID,
}
impl Default for OVERLAPPED_0 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct OVERLAPPED_0_0 {
    pub Offset: DWORD,
    pub OffsetHigh: DWORD,
}
pub const OWNER_SECURITY_INFORMATION: i32 = 1;
pub type PACL = *mut ACL;
pub type PDWORD = *mut u32;
pub type PHANDLE = *mut *mut core::ffi::c_void;
pub type PIO_APC_ROUTINE = Option<
    unsafe extern "system" fn(apccontext: PVOID, iostatusblock: PIO_STATUS_BLOCK, reserved: ULONG),
>;
pub type PIO_STATUS_BLOCK = *mut IO_STATUS_BLOCK;
pub type PLARGE_INTEGER = *mut LARGE_INTEGER;
pub type POBJECT_ATTRIBUTES = *mut OBJECT_ATTRIBUTES;
pub const PROTECTED_DACL_SECURITY_INFORMATION: u32 = 2147483648;
pub type PSECURITY_DESCRIPTOR = *mut core::ffi::c_void;
pub type PSECURITY_DESCRIPTOR_CONTROL = *mut u16;
pub type PSID = *mut core::ffi::c_void;
pub type PUNICODE_STRING = *mut UNICODE_STRING;
pub type PVOID = *mut core::ffi::c_void;
pub type PWSTR = *mut u16;
pub const READ_CONTROL: i32 = 131072;
#[repr(C)]
#[derive(Clone, Copy)]
pub struct SECURITY_DESCRIPTOR {
    pub Revision: BYTE,
    pub Sbz1: BYTE,
    pub Control: SECURITY_DESCRIPTOR_CONTROL,
    pub Owner: PSID,
    pub Group: PSID,
    pub Sacl: PACL,
    pub Dacl: PACL,
}
impl Default for SECURITY_DESCRIPTOR {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
pub type SECURITY_DESCRIPTOR_CONTROL = u16;
pub const SECURITY_DESCRIPTOR_REVISION: i32 = 1;
pub type SECURITY_INFORMATION = u32;
#[cfg(target_arch = "x86")]
pub const SECURITY_MAX_SID_SIZE: u32 = 68;
#[cfg(any(
    target_arch = "aarch64",
    target_arch = "arm64ec",
    target_arch = "x86_64"
))]
pub const SECURITY_MAX_SID_SIZE: u64 = 68;
pub const SE_DACL_PRESENT: i32 = 4;
pub const SE_DACL_PROTECTED: i32 = 4096;
pub const SE_FILE_OBJECT: SE_OBJECT_TYPE = 1;
pub type SE_OBJECT_TYPE = i32;
#[repr(C)]
#[derive(Clone, Copy)]
pub struct SID {
    pub Revision: BYTE,
    pub SubAuthorityCount: BYTE,
    pub IdentifierAuthority: SID_IDENTIFIER_AUTHORITY,
    pub SubAuthority: [DWORD; 1],
}
impl Default for SID {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy)]
pub struct SID_AND_ATTRIBUTES {
    pub Sid: PSID,
    pub Attributes: DWORD,
}
impl Default for SID_AND_ATTRIBUTES {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy)]
pub struct SID_IDENTIFIER_AUTHORITY {
    pub Value: [BYTE; 6],
}
impl Default for SID_IDENTIFIER_AUTHORITY {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
pub const STATUS_INVALID_INFO_CLASS: NTSTATUS = 0xC0000003_u32 as _;
pub const STATUS_INVALID_PARAMETER: NTSTATUS = 0xC000000D_u32 as _;
pub const STATUS_NOT_SUPPORTED: NTSTATUS = 0xC00000BB_u32 as _;
pub const STATUS_NO_MORE_FILES: NTSTATUS = 0x80000006_u32 as _;
pub const STATUS_REPARSE_POINT_ENCOUNTERED: NTSTATUS = 0xC000050B_u32 as _;
pub const STATUS_STOPPED_ON_SYMLINK: NTSTATUS = 0x8000002D_u32 as _;
pub const SYNCHRONIZE: i32 = 1048576;
pub type TOKEN_INFORMATION_CLASS = i32;
#[repr(C)]
#[derive(Clone, Copy)]
pub struct TOKEN_OWNER {
    pub Owner: PSID,
}
impl Default for TOKEN_OWNER {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
pub const TOKEN_QUERY: i32 = 8;
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct TOKEN_USER {
    pub User: SID_AND_ATTRIBUTES,
}
#[cfg(target_arch = "x86")]
pub const TOKEN_USER_MAX_SIZE: u32 = 76;
#[cfg(any(
    target_arch = "aarch64",
    target_arch = "arm64ec",
    target_arch = "x86_64"
))]
pub const TOKEN_USER_MAX_SIZE: u64 = 84;
pub const TokenOwner: TOKEN_INFORMATION_CLASS = 4;
pub const TokenUser: TOKEN_INFORMATION_CLASS = 1;
pub type UCHAR = u8;
pub type ULONG = u32;
pub type ULONGLONG = u64;
pub type ULONG_PTR = usize;
#[repr(C)]
#[derive(Clone, Copy)]
pub struct UNICODE_STRING {
    pub Length: USHORT,
    pub MaximumLength: USHORT,
    pub Buffer: PWSTR,
}
impl Default for UNICODE_STRING {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
pub const UNPROTECTED_DACL_SECURITY_INFORMATION: i32 = 536870912;
pub type USHORT = u16;
pub type WCHAR = u16;
pub type WELL_KNOWN_SID_TYPE = i32;
pub type WORD = u16;
pub const WRITE_DAC: i32 = 262144;
pub const WinWorldSid: WELL_KNOWN_SID_TYPE = 1;
