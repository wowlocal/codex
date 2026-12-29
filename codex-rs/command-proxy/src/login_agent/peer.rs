//! Authenticate both ends of a login session with the kernel's peer audit token.
//! A PID alone can be reused. Checking the caller's own designated requirement
//! permits a signed update while rejecting unrelated tools run by the same UID.

use core_foundation::base::CFType;
use core_foundation::base::CFTypeRef;
use core_foundation::base::TCFType;
use core_foundation::data::CFData;
use core_foundation::dictionary::CFDictionary;
use core_foundation::dictionary::CFDictionaryRef;
use core_foundation::string::CFString;
use core_foundation::string::CFStringRef;
use security_framework::os::macos::code_signing::Flags;
use security_framework::os::macos::code_signing::GuestAttributes;
use security_framework::os::macos::code_signing::SecCode;
use security_framework::os::macos::code_signing::SecRequirement;
use std::io;
use std::os::fd::AsRawFd;
use tokio::net::UnixStream;

unsafe extern "C" {
    static kSecCodeInfoTeamIdentifier: CFStringRef;
    fn SecCodeCopySigningInformation(
        code: CFTypeRef,
        flags: u32,
        information: *mut CFDictionaryRef,
    ) -> i32;
    fn SecCodeCopyDesignatedRequirement(
        code: CFTypeRef,
        flags: u32,
        requirement: *mut <SecRequirement as TCFType>::Ref,
    ) -> i32;
}

pub(super) async fn verified(stream: UnixStream) -> io::Result<UnixStream> {
    tokio::task::spawn_blocking(move || {
        verify(&stream)?;
        Ok(stream)
    })
    .await?
}

fn verify(stream: &UnixStream) -> io::Result<()> {
    // SAFETY: geteuid has no preconditions.
    if stream.peer_cred()?.uid() != unsafe { libc::geteuid() } {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    // Darwin's audit_token_t is eight 32-bit words. Treat it as opaque bytes.
    let mut bytes = [0_u8; 32];
    let mut len = bytes.len() as libc::socklen_t;
    // SAFETY: the connected socket and both output buffers are live for the call.
    let result = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_LOCAL,
            libc::LOCAL_PEERTOKEN,
            bytes.as_mut_ptr().cast(),
            &mut len,
        )
    };
    if result != 0 || len as usize != bytes.len() {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let token = CFData::from_buffer(&bytes);
    let mut attrs = GuestAttributes::new();
    attrs.set_audit_token(token.as_concrete_TypeRef());
    let flags = Flags::NONE;
    let peer = SecCode::copy_guest_with_attribues(/*host*/ None, &attrs, flags)
        .map_err(io::Error::other)?;
    let own = SecCode::for_self(flags).map_err(io::Error::other)?;
    // Both shipped entrypoints can use an agent run by the CLI. Require
    // Developer ID signatures from our own team and only these identifiers.
    // Local ad-hoc builds can only communicate with their own exact build.
    if let Some(team) = signing_team(&own)? {
        let requirement: SecRequirement = format!(
            r#"anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists
               and certificate leaf[field.1.2.840.113635.100.6.1.13] exists
               and certificate leaf[subject.OU] = "{team}"
               and (identifier "codex" or identifier "codex-app-server")"#
        )
        .parse()
        .map_err(io::Error::other)?;
        own.check_validity(Flags::NO_NETWORK_ACCESS, &requirement)
            .map_err(io::Error::other)?;
        return peer
            .check_validity(Flags::NO_NETWORK_ACCESS, &requirement)
            .map_err(io::Error::other);
    }
    let mut raw = std::ptr::null_mut();
    // SAFETY: Security accepts dynamic SecCode objects for static queries.
    // The Copy rule transfers one retained reference on success.
    let status =
        unsafe { SecCodeCopyDesignatedRequirement(own.as_CFTypeRef(), flags.bits(), &mut raw) };
    if status != 0 || raw.is_null() {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    // SAFETY: the successful call above returned a retained SecRequirement.
    let requirement = unsafe { SecRequirement::wrap_under_create_rule(raw) };
    peer.check_validity(Flags::NO_NETWORK_ACCESS, &requirement)
        .map_err(io::Error::other)
}

fn signing_team(code: &SecCode) -> io::Result<Option<String>> {
    const SIGNING_INFORMATION: u32 = 1 << 1;
    let mut raw = std::ptr::null();
    // SAFETY: Security accepts a live SecCode and writes a retained dictionary.
    let status = unsafe {
        SecCodeCopySigningInformation(code.as_CFTypeRef(), SIGNING_INFORMATION, &mut raw)
    };
    if status != 0 || raw.is_null() {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    // SAFETY: the Copy call returned Core Foundation keys and values. The
    // constant dictionary key is borrowed from Security.framework.
    let info = unsafe { CFDictionary::<CFType, CFType>::wrap_under_create_rule(raw) };
    let key = unsafe { kSecCodeInfoTeamIdentifier.cast() };
    let Some(value) = info.find(key) else {
        return Ok(None);
    };
    let team = value
        .downcast::<CFString>()
        .ok_or(io::ErrorKind::InvalidData)?
        .to_string();
    if team.is_empty() || !team.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(Some(team))
}
