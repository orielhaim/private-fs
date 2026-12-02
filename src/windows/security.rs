//! Owned SIDs and protected owner-only descriptors. No pathname ACL APIs.
#![allow(unsafe_code)]
use super::{bindings::*, bool_result};
use crate::{Error, Result};
use std::{
    io,
    mem::{offset_of, size_of},
    os::windows::io::{AsHandle, AsRawHandle, FromRawHandle, OwnedHandle},
    ptr,
};

#[derive(Clone, Debug)]
pub(super) struct Sid([u32; SECURITY_MAX_SID_SIZE as usize / size_of::<u32>()]);
impl Sid {
    pub(super) fn process_user() -> Result<Self> {
        let mut token = ptr::null_mut();
        // SAFETY: a pseudo process handle and writable HANDLE output.
        bool_result(unsafe {
            OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY as u32, &mut token)
        })?;
        // SAFETY: OpenProcessToken succeeded and transferred a unique live handle.
        let token = unsafe { OwnedHandle::from_raw_handle(token) };
        let mut buffer = [0usize; (TOKEN_USER_MAX_SIZE as usize).div_ceil(size_of::<usize>())];
        let mut bytes = 0;
        // SAFETY: the token stays live and the pointer-aligned buffer holds the
        // largest TOKEN_USER payload, including the SID it points to.
        bool_result(unsafe {
            GetTokenInformation(
                token.as_raw_handle(),
                TokenUser,
                buffer.as_mut_ptr().cast(),
                size_of_val(&buffer) as u32,
                &mut bytes,
            )
        })?;
        if (bytes as usize) < size_of::<TOKEN_USER>() {
            return Err(Error::OwnerMismatch);
        }
        // SAFETY: the successful API filled TOKEN_USER at the aligned buffer start.
        unsafe { Self::copy_from((*(buffer.as_ptr().cast::<TOKEN_USER>())).User.Sid) }
    }
    pub(super) unsafe fn copy_from(sid: PSID) -> Result<Self> {
        // SAFETY: caller guarantees a live SID from the Windows security APIs.
        if sid.is_null() || unsafe { IsValidSid(sid) } == 0 {
            return Err(Error::OwnerMismatch);
        }
        let mut copy = Self([0; SECURITY_MAX_SID_SIZE as usize / size_of::<u32>()]);
        // SAFETY: aligned destination holds any valid SID and the source remains live.
        bool_result(unsafe {
            CopySid(size_of_val(&copy.0) as u32, copy.0.as_mut_ptr().cast(), sid)
        })?;
        Ok(copy)
    }
    pub(super) fn as_ptr(&self) -> PSID {
        // Win32 declares these input SIDs as mutable pointers but reads them only.
        ptr::NonNull::from_ref(&self.0).cast().as_ptr()
    }
}

fn security_result(error: DWORD) -> Result<()> {
    if error == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(error as i32).into())
    }
}

const ACE_SID_OFFSET: usize = offset_of!(ACCESS_ALLOWED_ACE, SidStart);

fn owner_acl(user: &Sid) -> Result<Vec<u32>> {
    // SAFETY: user owns a valid SID copied from TokenUser.
    let bytes = size_of::<ACL>() + ACE_SID_OFFSET + unsafe { GetLengthSid(user.as_ptr()) } as usize;
    let mut acl = vec![0u32; bytes.div_ceil(size_of::<u32>())];
    let acl_ptr = acl.as_mut_ptr().cast();
    // SAFETY: aligned storage covers the ACL and one ACE for the live SID.
    unsafe {
        bool_result(InitializeAcl(acl_ptr, bytes as u32, ACL_REVISION as u32))?;
        bool_result(AddAccessAllowedAce(
            acl_ptr,
            ACL_REVISION as u32,
            FILE_ALL_ACCESS as u32,
            user.as_ptr(),
        ))?;
    }
    Ok(acl)
}

pub(super) struct Descriptor<'a> {
    _sid: &'a Sid,
    _acl: Vec<u32>,
    descriptor: SECURITY_DESCRIPTOR,
}
impl<'a> Descriptor<'a> {
    pub(super) fn new(user: &'a Sid) -> Result<Self> {
        let mut acl = owner_acl(user)?;
        let mut descriptor = SECURITY_DESCRIPTOR::default();
        let sd = (&raw mut descriptor).cast();
        // SAFETY: the descriptor borrows the caller's SID and owns the ACL's heap
        // allocation. Moving the descriptor leaves both addresses valid.
        unsafe {
            bool_result(InitializeSecurityDescriptor(
                sd,
                SECURITY_DESCRIPTOR_REVISION as u32,
            ))?;
            bool_result(SetSecurityDescriptorOwner(sd, user.as_ptr(), 0))?;
            bool_result(SetSecurityDescriptorDacl(sd, 1, acl.as_mut_ptr().cast(), 0))?;
            bool_result(SetSecurityDescriptorControl(
                sd,
                SE_DACL_PROTECTED as u16,
                SE_DACL_PROTECTED as u16,
            ))?;
        }
        Ok(Self {
            _sid: user,
            _acl: acl,
            descriptor,
        })
    }
    pub(super) fn as_ptr(&mut self) -> PSECURITY_DESCRIPTOR {
        (&raw mut self.descriptor).cast()
    }
}
struct SecurityInfo(PSECURITY_DESCRIPTOR);
impl Drop for SecurityInfo {
    fn drop(&mut self) {
        // SAFETY: GetSecurityInfo allocated the descriptor with LocalAlloc.
        unsafe {
            LocalFree(self.0);
        }
    }
}
pub(super) fn verify(handle: impl AsHandle, user: &Sid) -> Result<()> {
    inspect(handle, user, true)
}
fn inspect(handle: impl AsHandle, user: &Sid, check_acl: bool) -> Result<()> {
    let mut owner = ptr::null_mut();
    let mut acl = ptr::null_mut();
    let mut raw = ptr::null_mut();
    // SAFETY: live borrowed handle, matching writable outputs. Windows owns the
    // owner/ACL subobjects inside the returned self-relative descriptor.
    security_result(unsafe {
        GetSecurityInfo(
            handle.as_handle().as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION as u32
                | if check_acl {
                    DACL_SECURITY_INFORMATION as u32
                } else {
                    0
                },
            &mut owner,
            ptr::null_mut(),
            if check_acl { &mut acl } else { ptr::null_mut() },
            ptr::null_mut(),
            &mut raw,
        )
    })?;
    let info = SecurityInfo(raw);
    if raw.is_null() || owner.is_null() {
        return Err(Error::OwnerMismatch);
    }
    // SAFETY: owner belongs to info and user to the retained Sid allocation.
    if unsafe { IsValidSid(owner) == 0 || EqualSid(owner, user.as_ptr()) == 0 } {
        return Err(Error::OwnerMismatch);
    }
    if !check_acl {
        return Ok(());
    }
    let mut control = 0;
    let mut revision = 0;
    // SAFETY: initialized security descriptor and writable scalar outputs.
    bool_result(unsafe { GetSecurityDescriptorControl(info.0, &mut control, &mut revision) })?;
    let required = (SE_DACL_PROTECTED | SE_DACL_PRESENT) as u16;
    if control & required != required || acl.is_null() {
        return Err(Error::InsecureAcl);
    }
    // SAFETY: a non-null ACL inside the successful GetSecurityInfo allocation.
    unsafe {
        if IsValidAcl(acl) == 0 {
            return Err(Error::InsecureAcl);
        }
        let mut size = ACL_SIZE_INFORMATION::default();
        bool_result(GetAclInformation(
            acl,
            (&raw mut size).cast(),
            size_of::<ACL_SIZE_INFORMATION>() as u32,
            AclSizeInformation,
        ))?;
        if size.AceCount != 1 {
            return Err(Error::InsecureAcl);
        }
        let mut raw_ace = ptr::null_mut();
        bool_result(GetAce(acl, 0, &mut raw_ace))?;
        let Some(ace) = ptr::NonNull::new(raw_ace) else {
            return Err(Error::InsecureAcl);
        };
        let ace_address = ace.addr().get();
        let Some(offset) = ace_address.checked_sub(acl.addr()) else {
            return Err(Error::InsecureAcl);
        };
        let Some(remaining) = (size.AclBytesInUse as usize).checked_sub(offset) else {
            return Err(Error::InsecureAcl);
        };
        if offset < size_of::<ACL>()
            || !ace_address.is_multiple_of(align_of::<ACCESS_ALLOWED_ACE>())
            || remaining < size_of::<ACE_HEADER>()
        {
            return Err(Error::InsecureAcl);
        }
        let header = *ace.cast::<ACE_HEADER>().as_ptr();
        let ace_size = usize::from(header.AceSize);
        if header.AceType != ACCESS_ALLOWED_ACE_TYPE as u8
            || header.AceFlags != 0
            || ace_size < ACE_SID_OFFSET + offset_of!(SID, SubAuthority)
            || ace_size > remaining
        {
            return Err(Error::InsecureAcl);
        }
        if (*ace.cast::<ACCESS_ALLOWED_ACE>().as_ptr()).Mask != FILE_ALL_ACCESS as u32 {
            return Err(Error::InsecureAcl);
        }
        // The fixed SID header fits. Check the declared tail before Windows reads it.
        let sid = ace.as_ptr().cast::<u8>().add(ACE_SID_OFFSET).cast::<SID>();
        if GetSidLengthRequired((*sid).SubAuthorityCount) as usize != ace_size - ACE_SID_OFFSET
            || IsValidSid(sid.cast()) == 0
            || EqualSid(sid.cast(), user.as_ptr()) == 0
        {
            return Err(Error::InsecureAcl);
        }
    }
    Ok(())
}

pub(super) fn harden(handle: impl AsHandle, user: &Sid) -> Result<()> {
    inspect(handle.as_handle(), user, false)?;
    let mut acl = owner_acl(user)?;
    // SAFETY: the handle and ACL remain live. Ownership was checked before mutation.
    security_result(unsafe {
        SetSecurityInfo(
            handle.as_handle().as_raw_handle(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION as u32 | PROTECTED_DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            acl.as_mut_ptr().cast(),
            ptr::null_mut(),
        )
    })?;
    verify(handle, user)
}
