// Copyright 2025 Signal Messenger, LLC.
// SPDX-License-Identifier: AGPL-3.0-only
// Follows the test harness in src/lib.rs (spqr v1.7.1).
// Run from examples/transcript.rs in a copy of the Rust crate with cargo run --locked --example transcript.

use rand::{CryptoRng, RngCore};
use sha2::{Digest, Sha256};
use spqr::*;

struct FixtureRng(u32);

impl CryptoRng for FixtureRng {}

impl RngCore for FixtureRng {
    fn next_u32(&mut self) -> u32 {
        self.0 = self.0.wrapping_mul(1664525).wrapping_add(1013904223);
        self.0
    }

    fn next_u64(&mut self) -> u64 {
        (self.next_u32() as u64) | ((self.next_u32() as u64) << 32)
    }

    fn fill_bytes(&mut self, data: &mut [u8]) {
        for value in data {
            *value = (self.next_u32() >> 24) as u8;
        }
    }
}

fn append(hash: &mut Sha256, data: &[u8]) {
    hash.update((data.len() as u32).to_be_bytes());
    hash.update(data);
}

fn transcript(mut a: Vec<u8>, mut b: Vec<u8>, rounds: usize, loss: bool) {
    let mut hash = Sha256::new();
    let mut rng = FixtureRng(0x51a1);
    append(&mut hash, &a);
    append(&mut hash, &b);
    let mut delayed = [None, None];
    for round in 0..rounds {
        step(&mut hash, &mut rng, &mut a, &mut b, &mut delayed[0], round, loss);
        step(&mut hash, &mut rng, &mut b, &mut a, &mut delayed[1], round, loss);
    }
    println!("{}", hex::encode(hash.finalize()));
}

fn step(
    hash: &mut Sha256,
    rng: &mut FixtureRng,
    sender: &mut Vec<u8>,
    receiver: &mut Vec<u8>,
    delayed: &mut Option<Send>,
    round: usize,
    loss: bool,
) {
    let result = send(sender, rng).unwrap();
    *sender = result.state.clone();
    append(hash, sender);
    append(hash, &result.msg);
    append(hash, result.key.as_deref().unwrap_or(&[]));
    if loss && round % 7 == 1 {
        return;
    }
    if loss && round % 7 == 2 {
        *delayed = Some(result);
        return;
    }
    for result in Some(result).into_iter().chain(delayed.take()) {
        let got = recv(receiver, &result.msg).unwrap();
        assert_eq!(got.key, result.key);
        *receiver = got.state;
        append(hash, receiver);
        append(hash, got.key.as_deref().unwrap_or(&[]));
    }
}

fn main() {
    let init = |direction| {
        initial_state(Params {
            direction,
            version: Version::V1,
            min_version: Version::V1,
            auth_key: &[41; 32],
            chain_params: ChainParams::default(),
        })
        .unwrap()
    };
    transcript(init(Direction::A2B), init(Direction::B2A), 180, false);
    transcript(init(Direction::A2B), init(Direction::B2A), 180, true);
    transcript(
        include_bytes!("../src/issue1275_a_state.in").to_vec(),
        include_bytes!("../src/issue1275_b_state.in").to_vec(),
        20,
        false,
    );
}
