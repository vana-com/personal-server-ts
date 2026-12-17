//! The attack table of the plan, section 7.4. The numbers are its rows.

mod common;

use common::*;
use keeper::attest::{self, check, Expected, PURPOSE_FRONT, PURPOSE_PERSON, PURPOSE_SEED};
use keeper::channel::{Direction, End};
use keeper::handoff::{open_share, seal_share, transcript, Opening, SessionKeys, FRONT, PERSON};
use keeper::testing::{FakeNsm, TEST_IMAGE};
use keeper::wire::{Conn, Frame, Refusal};
use serde_json::json;
use std::net::{SocketAddr, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

fn assign_refusal(front: &Sandbox, address: SocketAddr) -> Refusal {
    assign(front, address).err().expect("must be refused")
}

#[test]
fn a_handoff_works_also_through_a_host_that_only_looks() {
    let (front, person) = (front(), person());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let copy = seen.clone();
    let address = host(
        vec![person.address],
        Box::new(move |passing| {
            copy.lock().unwrap().extend(passing.payload.clone());
            Some(vec![passing])
        }),
    );
    let mut live = assign(&front, address).unwrap();
    let secret: serde_json::Value = serde_json::from_slice(SECRET).unwrap();
    assert_eq!(person.next(), Seen::Secret(secret.to_string()));
    assert_eq!(live.ask("a question").unwrap(), "a question");
    assert_eq!(live.ask_back("a callback").unwrap(), "a callback");
    live.session.end(End::Released);
    assert_eq!(person.next(), Seen::Ended("peer-closed".into()));

    let wire = seen.lock().unwrap();
    for marker in ["owner", "0xabc", "a question", "a callback", "ready"] {
        let marker = marker.as_bytes();
        assert!(!wire.windows(marker.len()).any(|part| part == marker));
    }
}

// --- Rows 1 and 6: another image, debug mode

#[test]
fn row_1_a_person_sandbox_with_another_image_or_in_debug_mode() {
    let front = front();
    let changed = person_with(FakeNsm::new(OTHER_IMAGE), 2_000);
    assert_eq!(assign_refusal(&front, changed.address), Refusal::ImageNotApproved);
    let debug = person_with(FakeNsm::new([0; 48]), 2_000);
    assert_eq!(assign_refusal(&front, debug.address), Refusal::DebugMode);
}

#[test]
fn row_6_a_staging_front_door_against_a_production_sandbox() {
    // Its own check already fails; nobody may get past the person's check either.
    let person = person();
    let staging = front_with(FakeNsm::new(OTHER_IMAGE), 2_000);
    assert_eq!(assign_refusal(&staging, person.address), Refusal::ImageNotApproved);
    let person = self::person();
    let document = |t2: [u8; 32], key: [u8; 32]| {
        let nsm = FakeNsm::with_role(OTHER_IMAGE, FRONT);
        attest::document(&nsm, PURPOSE_FRONT, Some(&t2), Some(&key)).unwrap()
    };
    assert_eq!(rogue_front(person.address, document), "image-not-approved");
}

// --- Rows 2 and 3: old proofs, other proofs, another assignment

#[test]
fn row_2_an_old_proof_or_another_sandboxs_proof() {
    let front = front();
    let (first, second) = (person(), person());
    let kept = Arc::new(Mutex::new(None));
    let keep = kept.clone();
    let address = host(
        vec![first.address],
        Box::new(move |passing| {
            if passing.frame == Frame::D2 {
                *keep.lock().unwrap() = Some(passing.payload.clone());
            }
            Some(vec![passing])
        }),
    );
    assign(&front, address).unwrap();
    let address = host(
        vec![second.address],
        Box::new(move |mut passing| {
            if passing.frame == Frame::D2 {
                passing.payload = kept.lock().unwrap().clone().unwrap();
            }
            Some(vec![passing])
        }),
    );
    // The assignment is random now, so an old proof already fails there.
    assert_eq!(assign_refusal(&front, address), Refusal::UserBinding);

    // The proof of `other` for this very assignment, sent on behalf of `victim`.
    let (victim, other) = (person(), person());
    let other_address = other.address;
    let side = Arc::new(Mutex::new(None));
    let address = host(
        vec![victim.address],
        Box::new(move |mut passing| {
            let mut side = side.lock().unwrap();
            if passing.frame == Frame::A2 {
                let conn = dial(other_address);
                conn.send(Frame::A2, &passing.payload).unwrap();
                *side = Some(conn.receive(Frame::D2, soon()).unwrap());
            }
            if passing.frame == Frame::D2 {
                passing.payload = side.take().unwrap();
            }
            Some(vec![passing])
        }),
    );
    assert_eq!(assign_refusal(&front, address), Refusal::Nonce);
}

#[test]
fn row_3_the_assignment_swapped_on_the_way() {
    let (front, person) = (front(), person());
    let address = host(
        vec![person.address],
        Box::new(|mut passing| {
            if passing.frame == Frame::A2 {
                let mut a2: serde_json::Value = serde_json::from_slice(&passing.payload).unwrap();
                a2["assignment"] = "ab".repeat(32).into();
                passing.payload = a2.to_string().into_bytes();
            }
            Some(vec![passing])
        }),
    );
    assert_eq!(assign_refusal(&front, address), Refusal::UserBinding);
}

// --- Row 4: two people crossed

#[test]
fn row_4_two_live_peoples_connections_crossed() {
    let front = front();
    let (alice, bob) = (person(), person());
    let crossing = Arc::new(Mutex::new(None::<Vec<u8>>));
    let taken = crossing.clone();
    let alice_address = host(
        vec![alice.address],
        Box::new(move |passing| {
            if passing.is(0, Way::Up, 4) {
                *taken.lock().unwrap() = Some(passing.payload);
                return Some(vec![]);
            }
            Some(vec![passing])
        }),
    );
    let bob_address = host(
        vec![bob.address],
        Box::new(move |mut passing| {
            if passing.is(0, Way::Up, 4) {
                passing.payload = crossing.lock().unwrap().take().unwrap();
            }
            Some(vec![passing])
        }),
    );
    let carol = person();
    let mut live_alice = assign(&front, alice_address).unwrap();
    let mut live_bob = assign(&front, bob_address).unwrap();
    let mut live_carol = assign(&front, carol.address).unwrap();
    assert_eq!(live_alice.ask("from alice").unwrap(), "from alice");
    assert_eq!(live_bob.ask("from bob").unwrap(), "from bob");

    // Alice's second request, with the right counter, goes to Bob's sandbox.
    live_alice.requests.set_read_timeout(Some(Duration::from_millis(200))).unwrap();
    assert_eq!(live_alice.ask("for alice only"), None);
    assert_eq!(live_bob.ask("from bob again"), None);
    assert!(matches!(bob.next(), Seen::Secret(_)));
    assert_eq!(bob.next(), Seen::Ended("tampered".into()));
    // Someone who was not touched goes on.
    assert_eq!(live_carol.ask("still here").unwrap(), "still here");
    assert_eq!(live_carol.ask_back("still here").unwrap(), "still here");
}

// --- Row 5: fake front doors

fn soon() -> Instant {
    Instant::now() + Duration::from_secs(5)
}

fn dial(address: SocketAddr) -> Conn {
    let stream = TcpStream::connect(address).unwrap();
    Conn::new(stream, Duration::from_secs(5)).unwrap()
}

const OPENING: ([u8; 32], [u8; 32]) = ([7; 32], [8; 32]);

/// The host plays front door and presents whatever `document` returns. Returns
/// the person sandbox's refusal.
fn rogue_front(
    address: SocketAddr,
    document: impl FnOnce([u8; 32], [u8; 32]) -> Vec<u8>,
) -> String {
    let conn = dial(address);
    let (assignment, nonce_f) = OPENING;
    let a2 =
        json!({ "v": 1, "assignment": hex::encode(assignment), "nonceF": hex::encode(nonce_f) });
    conn.send(Frame::A2, a2.to_string().as_bytes()).unwrap();
    let d2 = conn.receive(Frame::D2, soon()).unwrap();
    let (nonce_s, person_document) = d2.split_first_chunk().unwrap();
    let opening = Opening { assignment, nonce_f, nonce_s: *nonce_s };
    let person_key = person_key(person_document, &opening);
    let t2 = opening.t2(&person_key, person_document);
    let document = document(t2, [9; 32]);
    let tr = transcript(&t2, &document);
    let sealed = seal_share(&person_key, &tr, &[1; 32]).unwrap();
    let length = (document.len() as u32).to_be_bytes();
    let f2 = [&length[..], &document, &sealed].concat();
    conn.send(Frame::F2, &f2).unwrap();
    match conn.receive_any(Some(soon())).unwrap() {
        (Frame::Error, name) => String::from_utf8(name).unwrap(),
        (other, _) => panic!("the rogue front door got {other:?}"),
    }
}

fn person_key(document: &[u8], opening: &Opening) -> [u8; 32] {
    let expected = Expected {
        image: &TEST_IMAGE,
        role: PERSON,
        assignment: Some(&opening.assignment),
        nonce: &opening.t1(),
        purpose: PURPOSE_PERSON,
    };
    check(document, &expected, test_clock()).unwrap()
}

#[test]
fn row_5_fake_front_doors() {
    let refusal = |document: &dyn Fn([u8; 32], [u8; 32]) -> Vec<u8>| {
        let person = person();
        let said = rogue_front(person.address, document);
        assert_eq!(person.next(), Seen::Refused(said.clone()));
        // Used up: the real front door is refused too.
        assert_eq!(assign_refusal(&front(), person.address), Refusal::AlreadyAssigned);
        said
    };
    let nsm = FakeNsm::with_role(TEST_IMAGE, FRONT);

    assert_eq!(refusal(&|_, _| b"junk".to_vec()), "cose-parse");
    // A seed request made by a real front door.
    let seed = |_, key: [u8; 32]| attest::document(&nsm, PURPOSE_SEED, None, Some(&key)).unwrap();
    assert_eq!(refusal(&seed), "nonce");
    // Another person sandbox's document.
    let person_document = |t2: [u8; 32], key: [u8; 32]| {
        let nsm = FakeNsm::with_role(TEST_IMAGE, PERSON);
        attest::document(&nsm, PURPOSE_PERSON, Some(&t2), Some(&key)).unwrap()
    };
    assert_eq!(refusal(&person_document), "wrong-role");
    // No key in it, or a key of another type.
    let no_key = |t2: [u8; 32], _| attest::document(&nsm, PURPOSE_FRONT, Some(&t2), None).unwrap();
    assert_eq!(refusal(&no_key), "no-pk");
    let long_key =
        |t2: [u8; 32], _| attest::document(&nsm, PURPOSE_FRONT, Some(&t2), Some(&[4; 65])).unwrap();
    assert_eq!(refusal(&long_key), "no-pk");
}

#[test]
fn row_5_a_real_front_door_used_as_a_signing_machine() {
    // `info` is all that Node can get signed. It chooses the report data.
    let front = front();
    let info = |t2: [u8; 32], _: [u8; 32]| {
        let args = json!({ "reportData": hex::encode(t2) });
        let info = Node::connect(&front.api).call("info", args).unwrap();
        hex::decode(&info["attestationDocument"].as_str().unwrap()[2..]).unwrap()
    };
    assert_eq!(rogue_front(person().address, info), "nonce");

    // Even with the right nonce and a key, the purpose gives it away.
    let nsm = FakeNsm::with_role(TEST_IMAGE, FRONT);
    let identity = |t2: [u8; 32], key: [u8; 32]| {
        let purpose = attest::identity_purpose(&t2);
        attest::document(&nsm, &purpose, Some(&t2), Some(&key)).unwrap()
    };
    assert_eq!(rogue_front(person().address, identity), "wrong-purpose");
}

#[test]
fn a_handoff_document_is_no_identity_evidence() {
    let nsm = FakeNsm::with_role(TEST_IMAGE, FRONT);
    let nonce = [3; 32];
    for purpose in [PURPOSE_FRONT, PURPOSE_PERSON, PURPOSE_SEED] {
        let document = attest::document(&nsm, purpose, Some(&nonce), Some(&[1; 32])).unwrap();
        let expected = Expected {
            image: &TEST_IMAGE,
            role: FRONT,
            assignment: None,
            nonce: &nonce,
            purpose: &attest::identity_purpose(&[4; 32]),
        };
        let refusal = check(&document, &expected, test_clock());
        assert_eq!(refusal, Err(Refusal::WrongPurpose));
    }
}

// --- Row 7: bytes changed on the way

/// Runs three exchanges through a host that changes the second one.
fn tamper(conn: usize, way: Way, change: fn(Passing, &[u8]) -> Vec<Passing>) -> (End, String) {
    let (front, person) = (front(), person());
    // Frames of the handoff before Node's first record, per connection and way.
    let first = match (conn, way) {
        (0, _) => 3,
        (_, Way::Up) => 2,
        (_, Way::Down) => 1,
    };
    let mut earlier = Vec::new();
    let address = host(
        vec![person.address],
        Box::new(move |passing| {
            if passing.is(conn, way, first) {
                earlier = passing.payload.clone();
            }
            if passing.is(conn, way, first + 1) {
                return Some(change(passing, &earlier));
            }
            Some(vec![passing])
        }),
    );
    let mut live = assign(&front, address).unwrap();
    let mut ask = |text| {
        if conn == 0 {
            live.ask(text)
        } else {
            live.ask_back(text)
        }
    };
    assert_eq!(ask("one").unwrap(), "one");
    let limit = Some(Duration::from_millis(300));
    let _ = ask("two");
    let _ = ask("six");
    // macOS refuses this on a socket that is already closed.
    let _ = live.requests.set_read_timeout(limit);
    assert_eq!(live.ask("no more"), None);
    assert_eq!(live.ask_back("no more"), None);
    let front_end = live.end();
    assert!(matches!(person.next(), Seen::Secret(_)));
    let Seen::Ended(person_end) = person.next() else {
        panic!("the person's session must end");
    };
    assert_eq!(assign_refusal(&front, person.address), Refusal::AlreadyAssigned);
    (front_end, person_end)
}

fn renumber(record: &[u8], counter_from: &[u8]) -> Vec<u8> {
    [&counter_from[..8], &record[8..]].concat()
}

#[test]
fn row_7_tampering_ends_the_session() {
    type Change = fn(Passing, &[u8]) -> Vec<Passing>;
    let replay: Change = |passing, earlier| {
        let payload = earlier.to_vec();
        vec![Passing { payload, ..passing }]
    };
    let replay_renumbered: Change = |passing, earlier| {
        let payload = renumber(earlier, &passing.payload);
        vec![Passing { payload, ..passing }]
    };
    let alter: Change = |mut passing, _| {
        *passing.payload.last_mut().unwrap() ^= 1;
        vec![passing]
    };
    let drop_it: Change = |_, _| vec![];
    let twice: Change = |passing, _| vec![passing.clone(), passing];
    let odd_frame: Change = |passing, _| {
        let frame = Frame::F2;
        vec![Passing { frame, ..passing }]
    };
    let changes = [
        (replay, Refusal::Sequence),
        (replay_renumbered, Refusal::AuthenticationFailed),
        (alter, Refusal::AuthenticationFailed),
        (drop_it, Refusal::Sequence),
        (twice, Refusal::Sequence),
        (odd_frame, Refusal::NotWaiting),
    ];
    std::thread::scope(|scope| {
        for (change, refusal) in changes {
            for conn in [0, 1] {
                // Changed towards the front door: it notices, the person hears.
                scope.spawn(move || {
                    let (front, person) = tamper(conn, Way::Down, change);
                    assert_eq!(front, End::Tampered(refusal));
                    assert_eq!(person, "peer-closed");
                });
                scope.spawn(move || {
                    let (front, person) = tamper(conn, Way::Up, change);
                    assert_eq!(front, End::PeerClosed);
                    assert_eq!(person, "tampered");
                });
            }
        }
    });
}

#[test]
fn row_7_a_record_sent_back_to_its_sender() {
    // As it is: the front door is waiting for another number.
    let reflected = tamper(0, Way::Up, |passing, _| vec![passing.on(Way::Down)]);
    assert_eq!(reflected.0, End::Tampered(Refusal::Sequence));
    // With the number the front door expects: only the key per direction is left.
    let renumbered = tamper(1, Way::Up, |passing, _| {
        let payload = [&2u64.to_be_bytes()[..], &passing.payload[8..]].concat();
        let passing = Passing { payload, ..passing };
        vec![passing.on(Way::Down)]
    });
    assert_eq!(renumbered.0, End::Tampered(Refusal::AuthenticationFailed));
}

#[test]
fn row_7_two_records_in_the_wrong_order() {
    let (mut sealer, mut opener) = (Direction::new(&[1; 32]), Direction::new(&[1; 32]));
    let (first, second) = (sealer.seal(b"one").unwrap(), sealer.seal(b"two").unwrap());
    assert_eq!(opener.open(&second).unwrap_err(), Refusal::Sequence);
    assert_eq!(opener.open(&first).unwrap()[..], *b"one");
    assert_eq!(opener.open(&first).unwrap_err(), Refusal::Sequence);
    let short = opener.open(&second[..7]).unwrap_err();
    assert_eq!(short, Refusal::AuthenticationFailed);
    let no_tag = opener.open(&second[..20]).unwrap_err();
    assert_eq!(no_tag, Refusal::AuthenticationFailed);
}

// --- Row 8: one assignment for life

#[test]
fn row_8_a_second_assignment() {
    let (front, person) = (front(), person());
    let mut live = assign(&front, person.address).unwrap();
    for _ in 0..2 {
        let refusal = assign_refusal(&front, person.address);
        assert_eq!(refusal, Refusal::AlreadyAssigned);
    }
    assert_eq!(live.ask("still mine").unwrap(), "still mine");
}

#[test]
fn row_8_two_front_doors_race_for_one_sandbox() {
    let fronts = [front(), front()];
    for _ in 0..10 {
        let person = person();
        let results: Vec<_> = std::thread::scope(|scope| {
            let race = |front| scope.spawn(move || assign(front, person.address));
            let (one, two) = (race(&fronts[0]), race(&fronts[1]));
            vec![one.join().unwrap(), two.join().unwrap()]
        });
        let mut lives: Vec<_> = results
            .into_iter()
            .filter_map(|result| match result {
                Ok(live) => Some(live),
                Err(why) => {
                    assert_eq!(why, Refusal::AlreadyAssigned);
                    None
                }
            })
            .collect();
        assert_eq!(lives.len(), 1);
        assert_eq!(lives[0].ask("mine").unwrap(), "mine");
    }
}

// --- Row 9: cut at every point

#[test]
fn row_9_a_handoff_cut_at_every_message() {
    let cuts = [
        ("A2", 0, Way::Up, 0),
        ("D2", 0, Way::Down, 0),
        ("F2", 0, Way::Up, 1),
        ("C2", 0, Way::Down, 1),
        ("LINK", 1, Way::Up, 0),
        ("link", 1, Way::Up, 1),
        ("link-ok", 1, Way::Down, 0),
        ("secret", 0, Way::Up, 2),
        ("ready", 0, Way::Down, 2),
    ];
    std::thread::scope(|scope| {
        for (name, conn, way, index) in cuts {
            scope.spawn(move || {
                // The person must give up on a dead handoff before the retry.
                let (front, person) = (front(), person_with(FakeNsm::new(TEST_IMAGE), 400));
                let address = host(
                    vec![person.address],
                    Box::new(move |passing| (!passing.is(conn, way, index)).then(|| vec![passing])),
                );
                assert_eq!(assign_refusal(&front, address), Refusal::Failed, "{name}");
                let retry = assign(&front, person.address).map(|_| ());
                if name == "A2" {
                    assert_eq!(retry, Ok(()), "it never heard of the first try");
                } else {
                    assert_eq!(retry, Err(Refusal::AlreadyAssigned), "{name}");
                }
                let mut live = assign(&front, self::person().address).unwrap();
                assert_eq!(live.ask("fresh").unwrap(), "fresh");
            });
        }
    });
}

#[test]
fn silence_ends_a_handoff_at_its_time_limit() {
    let front = front_with(FakeNsm::new(TEST_IMAGE), 300);
    let person = person();
    let address = host(
        vec![person.address],
        Box::new(|passing| Some(if passing.frame == Frame::D2 { vec![] } else { vec![passing] })),
    );
    let start = Instant::now();
    assert_eq!(assign_refusal(&front, address), Refusal::Failed);
    assert!(start.elapsed() < Duration::from_secs(2));
}

// --- Row 10: another sandbox behind the same address

#[test]
fn row_10_the_sandbox_is_replaced_before_the_second_connection() {
    let front = front();
    let (old, new) = (person(), person());
    let records = Arc::new(Mutex::new(0));
    let count = records.clone();
    let address = host(
        vec![old.address, new.address],
        Box::new(move |passing| {
            if passing.conn == 0 && passing.way == Way::Up && passing.frame == Frame::Record {
                *count.lock().unwrap() += 1;
            }
            Some(vec![passing])
        }),
    );
    assert_eq!(assign_refusal(&front, address), Refusal::NotWaiting);
    assert_eq!(*records.lock().unwrap(), 0, "no secret was sent");
}

#[test]
fn row_10_the_sandbox_goes_away_during_a_session() {
    let (front, person) = (front(), person());
    let address = host(
        vec![person.address],
        Box::new(|passing| (!passing.is(0, Way::Up, 4)).then(|| vec![passing])),
    );
    let mut live = assign(&front, address).unwrap();
    assert_eq!(live.ask("one").unwrap(), "one");
    assert_eq!(live.ask("two"), None);
    assert_eq!(live.end(), End::PeerClosed);
    assert_eq!(live.ask_back("the other connection"), None);
}

// --- Row 14: broken documents

#[test]
fn row_14_broken_documents() {
    let nonce = [3; 32];
    let expected = Expected {
        image: &TEST_IMAGE,
        role: FRONT,
        assignment: None,
        nonce: &nonce,
        purpose: PURPOSE_FRONT,
    };
    let make = |nsm: &FakeNsm| {
        attest::measure_and_lock(nsm, attest::ROLE_PCR, b"front").unwrap();
        attest::document(nsm, PURPOSE_FRONT, Some(&nonce), Some(&[1; 32])).unwrap()
    };
    let verdict = |document: &[u8]| check(document, &expected, test_clock());
    let good = make(&FakeNsm::new(TEST_IMAGE));
    assert_eq!(verdict(&good), Ok([1; 32]));

    for length in 0..good.len() {
        assert_eq!(verdict(&good[..length]), Err(Refusal::CoseParse));
    }
    for _ in 0..300 {
        let mut flipped = good.clone();
        let bit = rand::random::<usize>() % (good.len() * 8);
        flipped[bit / 8] ^= 1 << (bit % 8);
        assert!(verdict(&flipped).is_err(), "bit {bit}");
        let random: Vec<u8> = (0..rand::random::<u8>()).map(|_| rand::random()).collect();
        assert!(verdict(&random).is_err());
    }

    let now = test_clock().now_ms().unwrap() / 1000;
    let expired = make(&FakeNsm::valid_between(TEST_IMAGE, (now - 100, now - 10)));
    assert_eq!(verdict(&expired), Err(Refusal::Chain));
    let early = make(&FakeNsm::valid_between(TEST_IMAGE, (now + 100, now + 200)));
    assert_eq!(verdict(&early), Err(Refusal::Chain));

    // A true chain with a signature that is too short, which AWS's own COSE
    // library answers with a panic.
    let parts: (
        serde_bytes::ByteBuf,
        serde_cbor::Value,
        serde_bytes::ByteBuf,
        serde_bytes::ByteBuf,
    ) = serde_cbor::from_slice(&good).unwrap();
    for length in [0, 1, 47, 95] {
        let signature = serde_bytes::ByteBuf::from(&parts.3[..length]);
        let short = serde_cbor::to_vec(&(&parts.0, &parts.1, &parts.2, signature)).unwrap();
        assert_eq!(verdict(&short), Err(Refusal::CoseSignature));
    }
    // Signed by the right sandbox, but not a document, or none at all.
    let nsm = FakeNsm::new(TEST_IMAGE);
    assert_eq!(verdict(&nsm.sign(b"\xa0")), Err(Refusal::DocParse));
    let nothing = (&parts.0, &parts.1, serde_cbor::Value::Null, &parts.3);
    let nothing = serde_cbor::to_vec(&nothing).unwrap();
    assert_eq!(verdict(&nothing), Err(Refusal::Payload));
}

#[test]
fn a_signed_indefinite_attestation_map_must_end_and_have_unique_fields() {
    use serde::de::IgnoredAny;
    use serde_bytes::ByteBuf;

    let nsm = FakeNsm::with_role(TEST_IMAGE, FRONT);
    let nonce = [3; 32];
    let key = [1; 32];
    let document = attest::document(&nsm, PURPOSE_FRONT, Some(&nonce), Some(&key)).unwrap();
    let (_, _, payload, _): (IgnoredAny, IgnoredAny, ByteBuf, IgnoredAny) =
        serde_cbor::from_slice(&document).unwrap();
    let expected = Expected {
        image: &TEST_IMAGE,
        role: FRONT,
        assignment: None,
        nonce: &nonce,
        purpose: PURPOSE_FRONT,
    };

    // Nitro can leave the map length open. Sign each variant over its original bytes.
    let mut map = payload.into_vec();
    assert_eq!(map[0], 0xa9); // nine fields in the software NSM's definite map
    map[0] = 0xbf;
    let verify = |ending: &[u8]| {
        let signed = nsm.sign(&[map.as_slice(), ending].concat());
        check(&signed, &expected, test_clock())
    };
    assert_eq!(verify(b"\xff"), Ok(key));
    assert_eq!(verify(b""), Err(Refusal::DocParse));
    assert_eq!(verify(b"\x69timestamp\x01\xff"), Err(Refusal::DocParse));
}

#[test]
fn the_software_nsm_signs_like_nitro() {
    use aws_nitro_enclaves_cose::{crypto::Openssl, CoseSign1};
    let nsm = FakeNsm::new(TEST_IMAGE);
    let document = attest::document(&nsm, PURPOSE_FRONT, None, None).unwrap();
    let cose = CoseSign1::from_bytes(&document).unwrap();
    let key = nsm.leaf().public_key().unwrap();
    assert!(cose.verify_signature::<Openssl>(&key).unwrap());
}

// --- Row 15 and the clock

#[test]
fn row_15_a_clock_that_is_wrong_and_cannot_be_set() {
    let (front, person) = (front(), person());
    let mut live = assign(&front, person.address).unwrap();
    front.keeper.check_clock();
    assert_eq!(live.ask("fine").unwrap(), "fine");

    let mut wrong = FakeNsm::new(TEST_IMAGE);
    wrong.time_offset_ms = 60 * 60 * 1000;
    let wrong = front_with(wrong, 2_000);
    let mut live = assign(&wrong, self::person().address).unwrap();
    if unsafe { libc::geteuid() } == 0 {
        return; // root would really change this machine's clock
    }
    wrong.keeper.check_clock();
    assert_eq!(live.ask("too late"), None);
    assert_eq!(live.end(), End::Clock);
    assert_eq!(assign_refusal(&wrong, self::person().address), Refusal::Clock);
    let status = Node::connect(&wrong.api).call("status", json!({})).unwrap();
    assert_eq!(status["refusal"], "clock");

    // A person sandbox with such a clock takes no person: its Node sees no secret.
    let mut nsm = FakeNsm::new(TEST_IMAGE);
    nsm.time_offset_ms = 60 * 60 * 1000;
    let person = person_with(nsm, 2_000);
    person.inner.keeper.check_clock();
    assert_eq!(assign_refusal(&self::front(), person.address), Refusal::Failed);
    assert_eq!(person.next(), Seen::Refused("clock".into()));
}

// --- Row 18: the callbacks connection

/// A true handoff up to C2 by a front door whose program does the rest wrong.
fn crooked_front(address: SocketAddr) -> (Conn, SessionKeys) {
    use hpke::{kem::X25519HkdfSha256, Kem, Serializable};
    let nsm = FakeNsm::with_role(TEST_IMAGE, FRONT);
    let conn = dial(address);
    let (assignment, nonce_f) = OPENING;
    let a2 =
        json!({ "v": 1, "assignment": hex::encode(assignment), "nonceF": hex::encode(nonce_f) });
    conn.send(Frame::A2, a2.to_string().as_bytes()).unwrap();
    let d2 = conn.receive(Frame::D2, soon()).unwrap();
    let (nonce_s, person_document) = d2.split_first_chunk().unwrap();
    let nonce_s = *nonce_s;
    let opening = Opening { assignment, nonce_f, nonce_s };
    let person_key = person_key(person_document, &opening);
    let t2 = opening.t2(&person_key, person_document);
    let (private, public) = X25519HkdfSha256::gen_keypair(&mut rand::rngs::OsRng);
    let key = public.to_bytes();
    let document = attest::document(&nsm, PURPOSE_FRONT, Some(&t2), Some(&key)).unwrap();
    let tr = transcript(&t2, &document);
    let sealed = seal_share(&person_key, &tr, &[1; 32]).unwrap();
    let length = (document.len() as u32).to_be_bytes();
    conn.send(Frame::F2, &[&length[..], &document, &sealed].concat()).unwrap();
    let c2 = conn.receive(Frame::C2, soon()).unwrap();
    let b = open_share(&private, &tr, &c2[4..84]).unwrap();
    let keys = SessionKeys::new(&[1; 32], &b, &tr);
    let mut opener = Direction::new(&keys.key("requests", "sb->fd"));
    assert_eq!(opener.open(&c2[84..]).unwrap()[..], *b"confirm");
    (conn, keys)
}

fn link(address: SocketAddr, assignment: [u8; 32], record: &[u8]) -> Result<Vec<u8>, Refusal> {
    let conn = dial(address);
    let link = json!({ "assignment": hex::encode(assignment) });
    conn.send(Frame::Link, link.to_string().as_bytes()).unwrap();
    // A rejected LINK gets an immediate ERR. Sending an extra, unread frame
    // can reset the TCP connection before the test reads that ERR.
    if !record.is_empty() {
        conn.send(Frame::Record, record).unwrap();
    }
    conn.receive(Frame::Record, soon())
}

#[test]
fn row_18_callbacks_with_the_keys_of_requests() {
    let person = person();
    let (_conn, keys) = crooked_front(person.address);
    let record = Direction::new(&keys.key("requests", "fd->sb")).seal(b"link").unwrap();
    assert_eq!(link(person.address, OPENING.0, &record), Err(Refusal::AuthenticationFailed));
    assert_eq!(person.next(), Seen::Refused("authentication-failed".into()));
}

#[test]
fn row_18_callbacks_dialled_twice_or_at_the_wrong_time() {
    // Before there is an assignment.
    let person = person();
    assert_eq!(link(person.address, OPENING.0, &[]), Err(Refusal::NotWaiting));
    let front = front();
    let mut live = assign(&front, person.address).unwrap();
    // When there is a session already, whatever assignment it names.
    let assignment = hex::decode(&live.session.id).unwrap().try_into().unwrap();
    assert_eq!(link(person.address, assignment, &[]), Err(Refusal::NotWaiting));
    assert_eq!(live.ask("undisturbed").unwrap(), "undisturbed");

    // For another assignment than the one that is waiting.
    let person = self::person();
    let (_conn, _keys) = crooked_front(person.address);
    assert_eq!(link(person.address, [1; 32], &[]), Err(Refusal::NotWaiting));
    assert_eq!(person.next(), Seen::Refused("not-waiting".into()));
}

#[test]
fn a_secret_without_the_callbacks_connection_is_not_taken() {
    let person = person_with(FakeNsm::new(TEST_IMAGE), 400);
    let (conn, keys) = crooked_front(person.address);
    let secret = Direction::new(&keys.key("requests", "fd->sb")).seal(SECRET).unwrap();
    conn.send(Frame::Record, &secret).unwrap();
    assert_eq!(conn.receive(Frame::Record, soon()), Err(Refusal::Failed));
    assert_eq!(person.next(), Seen::Refused("failed".into()));
}

#[test]
fn a_good_readback_cannot_hide_a_failed_extend_or_lock() {
    use aws_nitro_enclaves_nsm_api::api::{ErrorCode, Request, Response};
    use keeper::attest::{Nsm, ROLE_PCR};

    struct Broken(FakeNsm, u8);
    impl Nsm for Broken {
        fn call(&self, request: Request) -> Response {
            // The hardware did the work, but the caller did not get its acknowledgement.
            match (self.0.call(request), self.1) {
                (Response::ExtendPCR { .. }, 0) | (Response::LockPCR, 1) => {
                    Response::Error(ErrorCode::InvalidOperation)
                }
                (Response::ExtendPCR { .. }, 2) => Response::ExtendPCR { data: vec![0; 48] },
                (answer, _) => answer,
            }
        }
    }

    for fault in 0..3 {
        let nsm = Broken(FakeNsm::new(TEST_IMAGE), fault);
        assert_eq!(attest::measure_and_lock(&nsm, ROLE_PCR, b"front"), Err(Refusal::Failed));
    }
}

#[test]
fn certificate_validity_follows_the_nsm_even_when_the_wall_clock_is_ahead_or_behind() {
    let nonce = [1; 32];
    let expected = Expected {
        image: &TEST_IMAGE,
        role: FRONT,
        assignment: None,
        nonce: &nonce,
        purpose: PURPOSE_FRONT,
    };
    let proof = |from, until| {
        let signer = FakeNsm::valid_between(TEST_IMAGE, (from, until));
        attest::measure_and_lock(&signer, attest::ROLE_PCR, b"front").unwrap();
        attest::document(&signer, PURPOSE_FRONT, Some(&nonce), Some(&[3; 32])).unwrap()
    };
    let wall = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()
        as i64;
    let valid_on_wall = proof(wall - 60, wall + 60);
    let clock = attest::Clock::default();
    assert_eq!(check(&valid_on_wall, &expected, &clock), Err(Refusal::Clock));
    for skew in [-3600, 3600] {
        // Move the wall relative to the signed time without setting the machine's clock.
        let mut nsm = FakeNsm::new(TEST_IMAGE);
        nsm.time_offset_ms = -skew * 1000;
        let drift = clock.check(&nsm, i64::MAX).unwrap();
        assert!((drift - skew * 1000).abs() < 5000);
        assert_eq!(check(&valid_on_wall, &expected, &clock), Err(Refusal::Chain));
        let valid_on_nitro = proof(wall - skew - 60, wall - skew + 60);
        assert_eq!(check(&valid_on_nitro, &expected, &clock), Ok([3; 32]));
        let before = clock.now_ms().unwrap();
        std::thread::sleep(Duration::from_millis(5));
        assert!(clock.now_ms().unwrap() > before);
    }
}
