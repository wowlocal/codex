//! Transfer only accepted loopback sockets. No URLs, keychain data, or
//! listening sockets travel over this channel.

use rustix::io::FdFlags;
use rustix::net::RecvAncillaryBuffer;
use rustix::net::RecvAncillaryMessage;
use rustix::net::RecvFlags;
use rustix::net::ReturnFlags;
use rustix::net::SendAncillaryBuffer;
use rustix::net::SendAncillaryMessage;
use rustix::net::SendFlags;
use std::io;
use std::io::IoSlice;
use std::io::IoSliceMut;
use std::mem::MaybeUninit;
use std::os::fd::AsFd;
use tokio::io::Interest;
use tokio::net::TcpStream;
use tokio::net::UnixStream;

pub(super) async fn send(control: &UnixStream, client: &TcpStream) -> io::Result<()> {
    control
        .async_io(Interest::WRITABLE, || {
            let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
            let fds = [client.as_fd()];
            let mut message = SendAncillaryBuffer::new(&mut space);
            if !message.push(SendAncillaryMessage::ScmRights(&fds)) {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            let count = rustix::net::sendmsg(
                control,
                &[IoSlice::new(b"C")],
                &mut message,
                SendFlags::empty(),
            )?;
            if count == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            Ok(())
        })
        .await
}

pub(super) async fn receive(control: &UnixStream) -> io::Result<TcpStream> {
    let descriptor = control
        .async_io(Interest::READABLE, || {
            let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
            let mut message = RecvAncillaryBuffer::new(&mut space);
            let mut byte = [0];
            let read = rustix::net::recvmsg(
                control,
                &mut [IoSliceMut::new(&mut byte)],
                &mut message,
                RecvFlags::empty(),
            )?;
            if read.bytes == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            if byte != *b"C" || read.flags.contains(ReturnFlags::CTRUNC) {
                return Err(io::ErrorKind::InvalidData.into());
            }
            let mut messages = message.drain();
            let Some(RecvAncillaryMessage::ScmRights(mut fds)) = messages.next() else {
                return Err(io::ErrorKind::InvalidData.into());
            };
            let Some(fd) = fds.next() else {
                return Err(io::ErrorKind::InvalidData.into());
            };
            if fds.next().is_some() || messages.next().is_some() {
                return Err(io::ErrorKind::InvalidData.into());
            }
            rustix::io::fcntl_setfd(&fd, FdFlags::CLOEXEC)?;
            Ok(fd)
        })
        .await?;
    let tcp = std::net::TcpStream::from(descriptor);
    if !tcp.local_addr()?.ip().is_loopback() || !tcp.peer_addr()?.ip().is_loopback() {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    tcp.set_nonblocking(true)?;
    TcpStream::from_std(tcp)
}
