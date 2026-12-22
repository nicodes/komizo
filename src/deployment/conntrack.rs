//! Forget tracked UDP connections to exact published ports, over the kernel's
//! ctnetlink interface. The network driver leaves these entries behind, so a
//! sender that never pauses would keep its old destination, or none.
//! Headers are in host byte order; addresses, ports and zones in network order.
use anyhow::{Context, Result, anyhow, ensure};
use std::{
    collections::BTreeSet,
    io,
    net::{Ipv4Addr, SocketAddrV4},
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    time::Instant,
};

// Dump replies never exceed 32 KiB; a larger datagram is refused, not cut.
const RECEIVE_BYTES: usize = 64 << 10;
const MAX_FLOWS: usize = 1 << 20;
const DUMP_ATTEMPTS: usize = 5;

const HEADER: usize = 16;
const FAMILY_HEADER: usize = 4;
const ERROR: u16 = 2;
const DONE: u16 = 3;
const CT_NEW: u16 = 1 << 8;
const CT_GET: u16 = CT_NEW | 1;
const CT_DELETE: u16 = CT_NEW | 2;
const REQUEST: u16 = 1;
const ACK: u16 = 4;
const INTERRUPTED: u16 = 0x10;
const DUMP: u16 = 0x300;

const NESTED: u16 = 1 << 15;
const TYPE_MASK: u16 = 0x3fff;
const TUPLE_ORIGINAL: u16 = 1;
const ID: u16 = 12;
const ZONE: u16 = 18;
const TUPLE_IP: u16 = 1;
const TUPLE_PROTOCOL: u16 = 2;
const TUPLE_ZONE: u16 = 3;
const IPV4_SOURCE: u16 = 1;
const IPV4_DESTINATION: u16 = 2;
const PROTOCOL_NUMBER: u16 = 1;
const SOURCE_PORT: u16 = 2;
const DESTINATION_PORT: u16 = 3;

/// The original direction of one tracked UDP connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Flow {
    source: SocketAddrV4,
    destination: SocketAddrV4,
    /// The kernel's opaque identity of this very entry.
    id: [u8; 4],
    /// Zone of the whole entry, and zone of the original direction only.
    zone: Option<u16>,
    original_zone: Option<u16>,
}

fn align(length: usize) -> usize {
    (length + 3) & !3
}
fn array<const N: usize>(body: &[u8], offset: usize) -> Result<[u8; N]> {
    offset
        .checked_add(N)
        .and_then(|end| body.get(offset..end))
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(|| anyhow!("truncated connection tracking message"))
}
/// An attribute value of exactly this size.
fn exact<const N: usize>(value: &[u8]) -> Result<[u8; N]> {
    value
        .try_into()
        .map_err(|_| anyhow!("connection tracking attribute has an unexpected size"))
}

fn attribute(kind: u16, value: &[u8]) -> Vec<u8> {
    // Every value here is a fixed tuple part, far below the 16-bit bound.
    let mut bytes = ((4 + value.len()) as u16).to_ne_bytes().to_vec();
    bytes.extend(kind.to_ne_bytes());
    bytes.extend(value);
    bytes.resize(align(bytes.len()), 0);
    bytes
}
fn request(kind: u16, flags: u16, sequence: u32, attributes: &[u8]) -> Vec<u8> {
    let mut bytes = ((HEADER + FAMILY_HEADER + attributes.len()) as u32)
        .to_ne_bytes()
        .to_vec();
    bytes.extend(kind.to_ne_bytes());
    bytes.extend((REQUEST | flags).to_ne_bytes());
    bytes.extend(sequence.to_ne_bytes());
    bytes.extend([0; 4]);
    bytes.extend([libc::AF_INET as u8, 0, 0, 0]);
    bytes.extend(attributes);
    bytes
}
fn dump_request(sequence: u32) -> Vec<u8> {
    request(CT_GET, DUMP, sequence, &[])
}
/// The kernel flushes the WHOLE table for a delete without a tuple, so this is
/// the only encoder of a delete and it always writes the complete tuple. That
/// tuple may also name another entry by its reply direction; the identity makes
/// the kernel refuse anything but the dumped entry as not found.
fn delete_request(sequence: u32, flow: &Flow) -> Vec<u8> {
    let addresses = [
        attribute(IPV4_SOURCE, &flow.source.ip().octets()),
        attribute(IPV4_DESTINATION, &flow.destination.ip().octets()),
    ]
    .concat();
    let ports = [
        attribute(PROTOCOL_NUMBER, &[libc::IPPROTO_UDP as u8]),
        attribute(SOURCE_PORT, &flow.source.port().to_be_bytes()),
        attribute(DESTINATION_PORT, &flow.destination.port().to_be_bytes()),
    ]
    .concat();
    let mut tuple = [
        attribute(TUPLE_IP | NESTED, &addresses),
        attribute(TUPLE_PROTOCOL | NESTED, &ports),
    ]
    .concat();
    if let Some(zone) = flow.original_zone {
        tuple.extend(attribute(TUPLE_ZONE, &zone.to_be_bytes()));
    }
    let mut attributes = attribute(TUPLE_ORIGINAL | NESTED, &tuple);
    attributes.extend(attribute(ID, &flow.id));
    if let Some(zone) = flow.zone {
        attributes.extend(attribute(ZONE, &zone.to_be_bytes()));
    }
    request(CT_DELETE, ACK, sequence, &attributes)
}

/// The wanted attributes of one level, each at most once; others are skipped.
fn attributes<const N: usize>(mut body: &[u8], wanted: [u16; N]) -> Result<[Option<&[u8]>; N]> {
    let mut found = [None; N];
    while !body.is_empty() {
        let length = usize::from(u16::from_ne_bytes(array(body, 0)?));
        let kind = u16::from_ne_bytes(array(body, 2)?) & TYPE_MASK;
        ensure!(
            (4..=body.len()).contains(&length),
            "connection tracking attribute exceeds its message"
        );
        if let Some(index) = wanted.iter().position(|w| *w == kind) {
            ensure!(
                found[index].replace(&body[4..length]).is_none(),
                "connection tracking message repeats an attribute"
            );
        }
        body = &body[align(length).min(body.len())..];
    }
    Ok(found)
}
fn required(value: Option<&[u8]>) -> Result<&[u8]> {
    value.ok_or_else(|| anyhow!("connection tracking entry lacks a required attribute"))
}
fn zone(value: Option<&[u8]>) -> Result<Option<u16>> {
    value
        .map(|value| exact(value).map(u16::from_be_bytes))
        .transpose()
}

/// One table entry, or nothing when it is not an IPv4 UDP connection.
fn flow(body: &[u8]) -> Result<Option<Flow>> {
    let [family, ..] = array::<FAMILY_HEADER>(body, 0)?;
    if i32::from(family) != libc::AF_INET {
        return Ok(None);
    }
    let [tuple, id, entry_zone] = attributes(&body[FAMILY_HEADER..], [TUPLE_ORIGINAL, ID, ZONE])?;
    let [ip, protocol, original_zone] =
        attributes(required(tuple)?, [TUPLE_IP, TUPLE_PROTOCOL, TUPLE_ZONE])?;
    let [number, source_port, destination_port] = attributes(
        required(protocol)?,
        [PROTOCOL_NUMBER, SOURCE_PORT, DESTINATION_PORT],
    )?;
    let [number] = exact(required(number)?)?;
    if i32::from(number) != libc::IPPROTO_UDP {
        return Ok(None);
    }
    let [source, destination] = attributes(required(ip)?, [IPV4_SOURCE, IPV4_DESTINATION])?;
    let endpoint = |address: Option<&[u8]>, port: Option<&[u8]>| -> Result<SocketAddrV4> {
        Ok(SocketAddrV4::new(
            Ipv4Addr::from(exact::<4>(required(address)?)?),
            u16::from_be_bytes(exact(required(port)?)?),
        ))
    };
    Ok(Some(Flow {
        source: endpoint(source, source_port)?,
        destination: endpoint(destination, destination_port)?,
        id: exact(required(id)?)?,
        zone: zone(entry_zone)?,
        original_zone: zone(original_zone)?,
    }))
}

struct Message<'a> {
    kind: u16,
    body: &'a [u8],
}
/// Split one datagram into the messages answering `sequence`.
fn messages(mut datagram: &[u8], sequence: u32) -> Result<Vec<Message<'_>>> {
    let mut result = Vec::new();
    while !datagram.is_empty() {
        let length = usize::try_from(u32::from_ne_bytes(array(datagram, 0)?))?;
        ensure!(
            (HEADER..=datagram.len()).contains(&length),
            "connection tracking message exceeds its datagram"
        );
        let kind = u16::from_ne_bytes(array(datagram, 4)?);
        ensure!(
            u32::from_ne_bytes(array(datagram, 8)?) == sequence,
            "connection tracking reply answers another request"
        );
        if u16::from_ne_bytes(array(datagram, 6)?) & INTERRUPTED != 0 {
            return Err(Interrupted.into());
        }
        result.push(Message {
            kind,
            body: &datagram[HEADER..length],
        });
        datagram = &datagram[align(length).min(datagram.len())..];
    }
    ensure!(!result.is_empty(), "empty connection tracking reply");
    Ok(result)
}
/// The kernel's status: zero, or a negated error number.
fn status(body: &[u8]) -> Result<Option<io::Error>> {
    let code = i32::from_ne_bytes(array(body, 0)?);
    ensure!(
        (-4095..=0).contains(&code),
        "connection tracking reply has an invalid status"
    );
    Ok((code != 0).then(|| io::Error::from_raw_os_error(-code)))
}

/// Add this datagram's matching flows; true once the dump is complete.
fn collect(
    datagram: &[u8],
    sequence: u32,
    targets: &BTreeSet<SocketAddrV4>,
    flows: &mut Vec<Flow>,
) -> Result<bool> {
    let mut complete = false;
    for message in messages(datagram, sequence)? {
        ensure!(!complete, "connection tracking dump continues past its end");
        match message.kind {
            CT_NEW => {
                if let Some(flow) = flow(message.body)?
                    && targets.contains(&flow.destination)
                {
                    ensure!(
                        flows.len() < MAX_FLOWS,
                        "tracked connections exceed their bound"
                    );
                    flows.push(flow);
                }
            }
            DONE | ERROR => {
                if let Some(error) = status(message.body)? {
                    return Err(error).context("connection tracking dump refused");
                }
                ensure!(
                    message.kind == DONE,
                    "connection tracking dump was acknowledged without an end"
                );
                complete = true;
            }
            _ => return Err(anyhow!("unexpected connection tracking message")),
        }
    }
    Ok(complete)
}
/// True when the entry was deleted, false when it had already expired.
fn deleted(datagram: &[u8], sequence: u32) -> Result<bool> {
    let messages = messages(datagram, sequence)?;
    let [Message { kind: ERROR, body }] = messages.as_slice() else {
        return Err(anyhow!("unexpected connection tracking acknowledgment"));
    };
    match status(body)? {
        None => Ok(true),
        Some(error) if error.raw_os_error() == Some(libc::ENOENT) => Ok(false),
        Some(error) => Err(error).context("connection tracking delete refused"),
    }
}

struct Socket {
    descriptor: OwnedFd,
    deadline: Instant,
    buffer: Vec<u8>,
    sequence: u32,
}
impl Socket {
    fn open(deadline: Instant) -> Result<Self> {
        // SAFETY: no pointers; the result is checked before use.
        let descriptor = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
                libc::NETLINK_NETFILTER,
            )
        };
        if descriptor < 0 {
            return Err(io::Error::last_os_error()).context("open connection tracking socket");
        }
        Ok(Self {
            // SAFETY: a new, valid descriptor that nothing else owns.
            descriptor: unsafe { OwnedFd::from_raw_fd(descriptor) },
            deadline,
            buffer: vec![0; RECEIVE_BYTES],
            sequence: 0,
        })
    }
    fn next(&mut self) -> u32 {
        self.sequence += 1;
        self.sequence
    }
    fn send(&self, body: &[u8]) -> Result<()> {
        // SAFETY: pointer and length describe `body`, which outlives the call.
        let sent = unsafe {
            libc::send(
                self.descriptor.as_raw_fd(),
                body.as_ptr().cast(),
                body.len(),
                0,
            )
        };
        if sent < 0 {
            return Err(io::Error::last_os_error()).context("send connection tracking request");
        }
        ensure!(
            usize::try_from(sent)? == body.len(),
            "connection tracking request was sent short"
        );
        Ok(())
    }
    /// One whole datagram from the kernel, within the deadline.
    fn receive(&mut self) -> Result<&[u8]> {
        loop {
            let remaining = self.deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(io::Error::from(io::ErrorKind::TimedOut))
                    .context("connection tracking deadline expired");
            }
            let mut ready = libc::pollfd {
                fd: self.descriptor.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            let wait = remaining.as_millis().clamp(1, 60_000) as libc::c_int;
            // SAFETY: one initialized pollfd that outlives the call.
            let polled = unsafe { libc::poll(&mut ready, 1, wait) };
            if polled < 0 {
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(error).context("wait for connection tracking reply");
            }
            if polled == 0 {
                continue;
            }
            // SAFETY: sockaddr_nl is plain data for which all zeroes is valid.
            let mut sender: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
            let mut sender_size = size_of::<libc::sockaddr_nl>() as libc::socklen_t;
            // SAFETY: both buffers are writable for exactly the passed sizes.
            let received = unsafe {
                libc::recvfrom(
                    self.descriptor.as_raw_fd(),
                    self.buffer.as_mut_ptr().cast(),
                    self.buffer.len(),
                    libc::MSG_TRUNC,
                    (&raw mut sender).cast(),
                    &mut sender_size,
                )
            };
            if received < 0 {
                let error = io::Error::last_os_error();
                if matches!(
                    error.kind(),
                    io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
                ) {
                    continue;
                }
                return Err(error).context("receive connection tracking reply");
            }
            // MSG_TRUNC reports the full size of a datagram that did not fit.
            let received = usize::try_from(received)?;
            ensure!(
                received <= self.buffer.len(),
                "connection tracking reply exceeds its bound"
            );
            ensure!(
                sender_size as usize == size_of::<libc::sockaddr_nl>() && sender.nl_pid == 0,
                "connection tracking reply is not from the kernel"
            );
            return Ok(&self.buffer[..received]);
        }
    }
    fn flows(&mut self, targets: &BTreeSet<SocketAddrV4>) -> Result<Vec<Flow>> {
        let sequence = self.next();
        self.send(&dump_request(sequence))?;
        let mut flows = Vec::new();
        while !collect(self.receive()?, sequence, targets, &mut flows)? {}
        Ok(flows)
    }
}

/// The table changed under a dump, which may have missed entries.
#[derive(Debug)]
struct Interrupted;
impl std::fmt::Display for Interrupted {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("connection tracking dump was interrupted")
    }
}
impl std::error::Error for Interrupted {}

/// Repeat an interrupted dump from its start; any other failure is final.
fn uninterrupted<T>(deadline: Instant, mut dump: impl FnMut() -> Result<T>) -> Result<T> {
    for _ in 1..DUMP_ATTEMPTS {
        match dump() {
            Err(error) if error.is::<Interrupted>() && Instant::now() < deadline => {}
            result => return result,
        }
    }
    dump()
}

/// Each attempt has its own socket, so no rest of an earlier dump remains.
fn dump(targets: &BTreeSet<SocketAddrV4>, deadline: Instant) -> Result<(Socket, Vec<Flow>)> {
    uninterrupted(deadline, || {
        let mut socket = Socket::open(deadline)?;
        let flows = socket.flows(targets)?;
        Ok((socket, flows))
    })
}

/// Prove that this kernel answers and that its table can be read.
pub(super) fn probe(deadline: Instant) -> Result<()> {
    dump(&BTreeSet::new(), deadline).map(drop)
}

/// Delete every tracked UDP connection whose original destination is exactly
/// one of `targets`, and nothing else. Returns how many were deleted.
pub(super) fn forget(targets: &BTreeSet<SocketAddrV4>, deadline: Instant) -> Result<usize> {
    let (mut socket, flows) = dump(targets, deadline)?;
    let mut count = 0;
    for flow in flows {
        let sequence = socket.next();
        socket.send(&delete_request(sequence, &flow))?;
        count += usize::from(deleted(socket.receive()?, sequence)?);
    }
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TARGET: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 10), 24100);

    #[test]
    fn only_an_interrupted_dump_is_repeated_and_only_a_few_times() {
        let later = Instant::now() + std::time::Duration::from_secs(60);
        let run = |deadline, failures: usize, other: bool| {
            let mut calls = 0;
            let result = uninterrupted(deadline, || {
                calls += 1;
                if calls > failures {
                    Ok(calls)
                } else if other {
                    Err(anyhow!("refused"))
                } else {
                    messages(&message(0x100, 0x12, 7, &[]), 7).map(|_| 0)
                }
            });
            (result.is_ok(), calls)
        };
        assert_eq!(run(later, 2, false), (true, 3));
        assert_eq!(run(later, usize::MAX, false), (false, DUMP_ATTEMPTS));
        assert_eq!(run(later, usize::MAX, true), (false, 1));
        assert_eq!(run(Instant::now(), usize::MAX, false), (false, 1));
    }

    fn example() -> Flow {
        Flow {
            source: SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 7), 50000),
            destination: TARGET,
            id: [0xa1, 0xb2, 0xc3, 0xd4],
            zone: None,
            original_zone: None,
        }
    }
    /// The original tuple of `example` as the kernel writes it. All supported
    /// hosts are little-endian, so the fixtures are literal bytes.
    #[rustfmt::skip]
    const TUPLE: [u8; 52] = [
        52, 0, 1, 0x80,
        20, 0, 1, 0x80,
        8, 0, 1, 0, 198, 51, 100, 7,
        8, 0, 2, 0, 203, 0, 113, 10,
        28, 0, 2, 0x80,
        5, 0, 1, 0, 17, 0, 0, 0,
        6, 0, 2, 0, 0xc3, 0x50, 0, 0,
        6, 0, 3, 0, 0x5e, 0x24, 0, 0,
    ];
    const IDENTITY: [u8; 8] = [8, 0, 12, 0, 0xa1, 0xb2, 0xc3, 0xd4];
    const TUPLE_SOURCE_PORT: usize = 40;
    const TUPLE_DESTINATION: usize = 20;
    const TUPLE_NUMBER: usize = 32;
    const TUPLE_DESTINATION_PORT: usize = 48;

    fn message(kind: u16, flags: u16, sequence: u32, body: &[u8]) -> Vec<u8> {
        let mut bytes = ((16 + body.len()) as u32).to_le_bytes().to_vec();
        bytes.extend(kind.to_le_bytes());
        bytes.extend(flags.to_le_bytes());
        bytes.extend(sequence.to_le_bytes());
        bytes.extend(1234u32.to_le_bytes());
        bytes.extend(body);
        bytes
    }
    fn entry(family: u8, attributes: &[&[u8]]) -> Vec<u8> {
        anonymous(family, &[attributes, &[&IDENTITY]].concat())
    }
    fn anonymous(family: u8, attributes: &[&[u8]]) -> Vec<u8> {
        message(
            0x100,
            2,
            7,
            &[&[family, 0, 0, 0][..], &attributes.concat()].concat(),
        )
    }
    fn done() -> Vec<u8> {
        message(3, 2, 7, &[0; 4])
    }
    fn dump(datagram: &[u8]) -> Result<(bool, Vec<Flow>)> {
        let mut flows = Vec::new();
        let complete = collect(datagram, 7, &BTreeSet::from([TARGET]), &mut flows)?;
        Ok((complete, flows))
    }
    fn refused<T>(result: Result<T>, message: &str) {
        let error = format!("{:#}", result.err().expect(message));
        assert!(error.contains(message), "{error}");
    }

    #[test]
    fn requests_have_their_exact_bytes() {
        assert_eq!(
            dump_request(7),
            [20, 0, 0, 0, 1, 1, 1, 3, 7, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0]
        );
        let header = |length: u8| {
            [
                length, 0, 0, 0, 2, 1, 5, 0, 9, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0,
            ]
        };
        assert_eq!(
            delete_request(9, &example()),
            [&header(80)[..], &TUPLE, &IDENTITY].concat()
        );
        let zoned = Flow {
            zone: Some(0x0102),
            ..example()
        };
        assert_eq!(
            delete_request(9, &zoned),
            [
                &header(88)[..],
                &TUPLE,
                &IDENTITY,
                &[6, 0, 18, 0, 1, 2, 0, 0]
            ]
            .concat()
        );
        let mut tuple = TUPLE.to_vec();
        tuple[0] = 60;
        tuple.extend([6, 0, 3, 0, 1, 2, 0, 0]);
        let original = Flow {
            original_zone: Some(0x0102),
            ..example()
        };
        assert_eq!(
            delete_request(9, &original),
            [&header(88)[..], &tuple, &IDENTITY].concat()
        );
    }

    #[test]
    fn a_dump_of_several_messages_yields_exact_flows_with_their_zones() {
        let mut second = TUPLE;
        second[TUPLE_SOURCE_PORT + 1] = 0x51;
        let first = [
            // Reply tuple, status and an unknown attribute are skipped.
            entry(
                2,
                &[
                    &TUPLE,
                    &[8, 0, 2, 0x80, 1, 1, 1, 1],
                    &[8, 0, 3, 0, 0, 0, 1, 0x8e],
                    &[5, 0, 99, 0, 1, 0, 0, 0],
                ],
            ),
            entry(2, &[&second, &[6, 0, 18, 0, 1, 2, 0, 0]]),
        ]
        .concat();
        let (complete, flows) = dump(&first).unwrap();
        assert!(!complete);
        let mut other = example();
        other.source.set_port(0xc351);
        other.zone = Some(0x0102);
        assert_eq!(flows, [example(), other]);
        let mut zoned = TUPLE.to_vec();
        zoned[0] = 60;
        zoned.extend([6, 0, 3, 0, 0, 5, 0, 0]);
        let (complete, flows) = dump(&[entry(2, &[&zoned]), done()].concat()).unwrap();
        assert!(complete);
        assert_eq!(flows[0].original_zone, Some(5));
        assert!(dump(&done()).unwrap().1.is_empty());
    }

    #[test]
    fn only_the_exact_original_udp_destination_matches() {
        let changed = |offset: usize, value: u8| {
            let mut tuple = TUPLE;
            tuple[offset] = value;
            tuple
        };
        // As the reply direction of an unrelated original connection.
        let mut reply = TUPLE;
        reply[2] = 2;
        for (name, bytes) in [
            (
                "other address",
                entry(2, &[&changed(TUPLE_DESTINATION + 3, 11)]),
            ),
            (
                "other port",
                entry(2, &[&changed(TUPLE_DESTINATION_PORT + 1, 0x25)]),
            ),
            ("TCP", entry(2, &[&changed(TUPLE_NUMBER, 6)])),
            (
                "reply only",
                entry(2, &[&changed(TUPLE_DESTINATION_PORT, 0), &reply]),
            ),
            ("IPv6", entry(10, &[&TUPLE])),
        ] {
            assert!(dump(&bytes).unwrap().1.is_empty(), "{name}");
        }
        assert_eq!(dump(&entry(2, &[&TUPLE])).unwrap().1, [example()]);
    }

    #[test]
    fn truncated_and_hostile_replies_are_errors() {
        let whole = entry(2, &[&TUPLE]);
        for length in 0..whole.len() {
            assert!(dump(&whole[..length]).is_err(), "{length}");
            // The same cut behind a header that claims to be complete.
            if length >= 16 {
                let mut cut = whole[..length].to_vec();
                cut[0] = length as u8;
                assert!(dump(&cut).is_err(), "{length}");
            }
        }
        // No changed byte can cause a panic.
        for offset in 0..whole.len() {
            for value in 0..=255 {
                let mut bytes = whole.clone();
                bytes[offset] = value;
                let _ = dump(&bytes);
            }
        }
        for (offset, value) in [(0, 0), (0, 3), (0, 53), (4, 200), (28, 2)] {
            let mut tuple = TUPLE;
            tuple[offset] = value;
            assert!(dump(&entry(2, &[&tuple])).is_err(), "{offset} {value}");
        }
        refused(dump(&entry(2, &[&TUPLE, &TUPLE])), "repeats an attribute");
        refused(dump(&entry(2, &[])), "lacks a required attribute");
        refused(
            dump(&entry(2, &[&TUPLE, &[5, 0, 18, 0, 1, 0, 0, 0]])),
            "unexpected size",
        );
        refused(dump(&anonymous(2, &[&TUPLE])), "lacks a required attribute");
        refused(
            dump(&anonymous(2, &[&TUPLE, &[6, 0, 12, 0, 1, 2, 0, 0]])),
            "unexpected size",
        );
        refused(dump(&[done(), whole].concat()), "continues past its end");
        refused(dump(&message(0x100, 0x12, 7, &[])), "interrupted");
        refused(dump(&message(3, 2, 8, &[0; 4])), "another request");
        refused(dump(&message(4, 0, 7, &[])), "unexpected");
        refused(dump(&message(3, 2, 7, &[])), "truncated");
        refused(
            dump(&message(3, 2, 7, &5i32.to_le_bytes())),
            "invalid status",
        );
        refused(
            dump(&message(2, 0, 7, &i32::MIN.to_le_bytes())),
            "invalid status",
        );
        refused(
            dump(&message(2, 0, 7, &(-1i32).to_le_bytes())),
            "dump refused",
        );
    }

    #[test]
    fn a_vanished_entry_is_success_and_every_other_delete_answer_is_not() {
        let answer = |code: i32| message(2, 0, 7, &code.to_le_bytes());
        assert!(deleted(&answer(0), 7).unwrap());
        assert!(!deleted(&answer(-libc::ENOENT), 7).unwrap());
        refused(deleted(&answer(-libc::EPERM), 7), "delete refused");
        refused(deleted(&answer(0), 8), "another request");
        refused(deleted(&done(), 7), "unexpected");
        refused(deleted(&[answer(0), answer(0)].concat(), 7), "unexpected");
        refused(deleted(&[], 7), "empty");
    }
}
