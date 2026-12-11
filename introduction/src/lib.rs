//! Four-route secret transport between honest endpoints.
//!
//! Each slot represents a distinct route authenticated to both endpoints.
//! The caller must carry each packet over its route's private channel and supply
//! the route identity from that channel, never from the received packet.
//! At most one route per session may expose or modify a packet, and one
//! additional honest route may fail to deliver. Delivery order is arbitrary.
//! Session IDs must be fresh, and a sender must generate one set of packets per
//! roster and session. Retries reuse those packets.
//!
//! One packet from an ideal private route is independent of the root. Its
//! share is uniform because its nonzero field point scales a uniform slope.
//! The remaining fields are an independent verification key and MAC tags on
//! that share. Two honest packets authenticate each other's shares, even when
//! the other slots are missing or forged. Changing a share requires forging at
//! least one HMAC under the unrevealed key of an honest route.

use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::{ZeroizeOnDrop, Zeroizing};

pub const ROUTE_COUNT: usize = 4;
pub type Identity = [u8; 16];
type Word = [u8; 32];
type HmacSha256 = Hmac<Sha256>;

const AUTH_DOMAIN: &[u8] = b"pairlink/introduction/share-mac/v1\0";
const THRESHOLD: usize = 2;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Roster {
    pub session: Identity,
    pub sender: Identity,
    pub recipient: Identity,
    pub routes: [Identity; ROUTE_COUNT],
}

impl Roster {
    fn validate(&self) -> Result<(), Error> {
        if self.sender == self.recipient {
            return Err(Error::InvalidRoster);
        }
        for (index, route) in self.routes.iter().enumerate() {
            if *route == self.sender
                || *route == self.recipient
                || self.routes[..index].contains(route)
            {
                return Err(Error::InvalidRoster);
            }
        }
        Ok(())
    }
}

/// Deliberately omits Debug because every packet contains secret material.
#[derive(Clone, Deserialize, Serialize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct Packet {
    #[zeroize(skip)]
    pub roster: Roster,
    #[zeroize(skip)]
    pub index: u8,
    share: Word,
    verification_key: Word,
    tags: [Word; ROUTE_COUNT],
}

#[derive(Debug, Eq, PartialEq)]
pub enum Error {
    InvalidRoster,
    EntropyUnavailable,
    WrongRoster,
    InvalidIndex,
    WrongRoute,
    AlreadyComplete,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let message = match self {
            Self::InvalidRoster => "introduction requires two endpoints and four distinct routes",
            Self::EntropyUnavailable => "the system random source failed",
            Self::WrongRoster => "packet belongs to another introduction",
            Self::InvalidIndex => "packet has an invalid route index",
            Self::WrongRoute => "packet did not arrive on its authenticated route",
            Self::AlreadyComplete => "introduction is already complete",
        };
        f.write_str(message)
    }
}

impl std::error::Error for Error {}

pub enum Progress {
    Pending,
    Complete([u8; 32]),
}

/// Generate one degree-at-most-one share and four authenticators per route.
pub fn split(roster: Roster, root: &[u8; 32]) -> Result<[Packet; ROUTE_COUNT], Error> {
    roster.validate()?;
    let mut slope = Zeroizing::new([0u8; 32]);
    getrandom::getrandom(slope.as_mut()).map_err(|_| Error::EntropyUnavailable)?;
    let mut keys = Zeroizing::new([[0u8; 32]; ROUTE_COUNT]);
    for key in keys.iter_mut() {
        getrandom::getrandom(key).map_err(|_| Error::EntropyUnavailable)?;
    }
    Ok(std::array::from_fn(|index| {
        let x = point(index);
        let share = std::array::from_fn(|i| root[i] ^ field_multiply(x, slope[i]));
        Packet {
            roster,
            index: index as u8,
            share,
            verification_key: keys[index],
            tags: std::array::from_fn(|verifier| {
                share_mac(&keys[verifier], roster, index, verifier, &share)
                    .finalize()
                    .into_bytes()
                    .into()
            }),
        }
    }))
}

pub struct Collector {
    roster: Roster,
    packets: [Option<Packet>; ROUTE_COUNT],
    complete: bool,
}

impl Collector {
    pub fn new(roster: Roster) -> Result<Self, Error> {
        roster.validate()?;
        Ok(Self {
            roster,
            packets: std::array::from_fn(|_| None),
            complete: false,
        })
    }

    pub fn packet_count(&self) -> usize {
        self.packets.iter().flatten().count()
    }

    /// Save the first well-bound candidate from a route. Repeated candidates
    /// from that route are ignored, so a malicious route only gets one attempt.
    /// Callers must preserve this property across retries and restarts.
    pub fn push(
        &mut self,
        authenticated_route: Identity,
        packet: Packet,
    ) -> Result<Progress, Error> {
        if self.complete {
            return Err(Error::AlreadyComplete);
        }
        if packet.roster != self.roster {
            return Err(Error::WrongRoster);
        }
        let index = usize::from(packet.index);
        let expected_route = self.roster.routes.get(index).ok_or(Error::InvalidIndex)?;
        if *expected_route != authenticated_route {
            return Err(Error::WrongRoute);
        }
        if self.packets[index].is_some() {
            return Ok(Progress::Pending);
        }
        self.packets[index] = Some(packet);

        let mut accepted = self.packets.iter().flatten().filter(|candidate| {
            self.packets
                .iter()
                .flatten()
                .filter(|verifier| authenticates(candidate, verifier))
                .count()
                >= THRESHOLD
        });
        let (Some(first), Some(second)) = (accepted.next(), accepted.next()) else {
            return Ok(Progress::Pending);
        };

        let root = interpolate_at_zero(first, second);
        self.complete = true;
        self.packets = std::array::from_fn(|_| None);
        Ok(Progress::Complete(root))
    }
}

fn authenticates(candidate: &Packet, verifier: &Packet) -> bool {
    let verifier_index = usize::from(verifier.index);
    share_mac(
        &verifier.verification_key,
        candidate.roster,
        usize::from(candidate.index),
        verifier_index,
        &candidate.share,
    )
    .verify_slice(&candidate.tags[verifier_index])
    .is_ok()
}

fn share_mac(
    key: &Word,
    roster: Roster,
    share_index: usize,
    verifier_index: usize,
    share: &Word,
) -> HmacSha256 {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts every key length");
    // Every field after the domain separator has a fixed width.
    mac.update(AUTH_DOMAIN);
    mac.update(&roster.session);
    mac.update(&roster.sender);
    mac.update(&roster.recipient);
    for route in roster.routes {
        mac.update(&route);
    }
    mac.update(&[share_index as u8, verifier_index as u8]);
    mac.update(share);
    mac
}

fn interpolate_at_zero(first: &Packet, second: &Packet) -> Word {
    let x_first = point(usize::from(first.index));
    let x_second = point(usize::from(second.index));
    // P(0) = P(x_first) + x_first * (P(x_first) + P(x_second))/(x_first + x_second).
    // The only inverse is of a nonzero public value.
    let factor = field_multiply(x_first, field_inverse(x_first ^ x_second));
    std::array::from_fn(|i| {
        first.share[i] ^ field_multiply(factor, first.share[i] ^ second.share[i])
    })
}

fn point(index: usize) -> u8 {
    index as u8 + 1
}

fn field_inverse(value: u8) -> u8 {
    let mut power = value;
    let mut inverse = 1;
    // value^(2+4+...+128) = value^254.
    for _ in 0..7 {
        power = field_multiply(power, power);
        inverse = field_multiply(inverse, power);
    }
    inverse
}

fn field_multiply(mut left: u8, mut right: u8) -> u8 {
    let mut product = 0;
    // GF(2^8), reduced by x^8 + x^4 + x^3 + x + 1. Fixed eight rounds with
    // neither secret-dependent branches nor secret-indexed lookup tables.
    for _ in 0..8 {
        product ^= left & 0u8.wrapping_sub(right & 1);
        left = (left << 1) ^ (0x1b & 0u8.wrapping_sub(left >> 7));
        right >>= 1;
    }
    product
}

#[cfg(test)]
mod tests;
