use super::*;

const ROSTER: Roster = Roster {
    session: [1; 16],
    sender: [2; 16],
    recipient: [3; 16],
    routes: [[4; 16], [5; 16], [6; 16], [7; 16]],
};

fn permutation_orders([a, b, c]: [usize; 3]) -> [[usize; 3]; 6] {
    [
        [a, b, c],
        [a, c, b],
        [b, a, c],
        [b, c, a],
        [c, a, b],
        [c, b, a],
    ]
}

#[test]
fn reconstructs_with_one_corruption_and_one_dropout_in_every_order() {
    let root = std::array::from_fn(|index| index as u8 * 7);
    let pristine = split(ROSTER, &root).unwrap();

    for corrupt in 0..ROUTE_COUNT {
        for absent in (0..ROUTE_COUNT).filter(|index| *index != corrupt) {
            let surviving: Vec<_> = (0..ROUTE_COUNT).filter(|index| *index != absent).collect();
            for order in permutation_orders(surviving.try_into().unwrap()) {
                let mut packets = pristine.clone();
                let forged = &mut packets[corrupt];
                forged.share[0] ^= 1;
                forged.verification_key.fill(0);
                forged.tags[corrupt] = share_mac(
                    &forged.verification_key,
                    ROSTER,
                    corrupt,
                    corrupt,
                    &forged.share,
                )
                .finalize()
                .into_bytes()
                .into();
                let mut collector = Collector::new(ROSTER).unwrap();
                let mut all_honest_arrived = 0;
                let mut recovered = None;
                for index in order {
                    all_honest_arrived += usize::from(index != corrupt);
                    match collector
                        .push(ROSTER.routes[index], packets[index].clone())
                        .unwrap()
                    {
                        Progress::Pending => assert!(all_honest_arrived < THRESHOLD),
                        Progress::Complete(key) => {
                            assert_eq!(all_honest_arrived, THRESHOLD);
                            assert_eq!(collector.packet_count(), 0);
                            recovered = Some(key);
                            break;
                        }
                    }
                }
                assert_eq!(recovered, Some(root));
            }
        }
    }
}

#[test]
fn rejects_wrong_routes_sessions_and_indices_without_using_a_slot() {
    let [first, mut second, mut third, _] = split(ROSTER, &[13; 32]).unwrap();
    let mut collector = Collector::new(ROSTER).unwrap();
    assert_eq!(
        collector.push(ROSTER.routes[1], first.clone()).err(),
        Some(Error::WrongRoute)
    );
    second.roster.session[0] ^= 1;
    assert_eq!(
        collector.push(ROSTER.routes[1], second).err(),
        Some(Error::WrongRoster)
    );
    third.index = 4;
    assert_eq!(
        collector.push(ROSTER.routes[2], third).err(),
        Some(Error::InvalidIndex)
    );
    assert_eq!(collector.packet_count(), 0);
    assert!(matches!(
        collector.push(ROSTER.routes[0], first).unwrap(),
        Progress::Pending
    ));
}

#[test]
fn counts_each_authenticated_route_at_most_once() {
    let [first, second, ..] = split(ROSTER, &[21; 32]).unwrap();
    let mut collector = Collector::new(ROSTER).unwrap();
    assert!(matches!(
        collector.push(ROSTER.routes[0], first.clone()).unwrap(),
        Progress::Pending
    ));
    let mut conflicting = first.clone();
    conflicting.share[0] ^= 1;
    assert!(matches!(
        collector.push(ROSTER.routes[0], conflicting).unwrap(),
        Progress::Pending
    ));
    assert_eq!(collector.packet_count(), 1);
    assert!(matches!(
        collector.push(ROSTER.routes[1], second).unwrap(),
        Progress::Complete(key) if key == [21; 32]
    ));
    assert_eq!(
        collector.push(ROSTER.routes[0], first).err(),
        Some(Error::AlreadyComplete)
    );
}

#[test]
fn validates_roster_and_private_packet_round_trip() {
    let mut bad = ROSTER;
    bad.routes[1] = bad.routes[0];
    assert_eq!(split(bad, &[0; 32]).err(), Some(Error::InvalidRoster));
    assert_eq!(Collector::new(bad).err(), Some(Error::InvalidRoster));

    let packets = split(ROSTER, &[34; 32]).unwrap();
    let mut collector = Collector::new(ROSTER).unwrap();
    for (index, packet) in packets.into_iter().enumerate().take(2) {
        let encoded = Zeroizing::new(serde_json::to_vec(&packet).unwrap());
        let decoded = serde_json::from_slice(&encoded).unwrap();
        match collector.push(ROSTER.routes[index], decoded).unwrap() {
            Progress::Pending => assert_eq!(index, 0),
            Progress::Complete(key) => assert_eq!(key, [34; 32]),
        }
    }
}

#[test]
fn relabeling_old_packets_does_not_transfer_authentication() {
    let packets = split(ROSTER, &[55; 32]).unwrap();
    let mut new = ROSTER;
    new.session[0] ^= 1;
    let mut collector = Collector::new(new).unwrap();
    for (route, mut packet) in new.routes.into_iter().zip(packets) {
        packet.roster = new;
        assert!(matches!(
            collector.push(route, packet).unwrap(),
            Progress::Pending
        ));
    }
}

#[test]
fn field_arithmetic_checks() {
    assert_eq!(field_multiply(0x57, 0x13), 0xfe);
    for value in 1..=255 {
        assert_eq!(field_multiply(value, field_inverse(value)), 1);
    }
    for index in 0..ROUTE_COUNT {
        let mut seen = [false; 256];
        for slope in 0..=255 {
            let share = 0xcd ^ field_multiply(point(index), slope);
            assert!(!seen[usize::from(share)]);
            seen[usize::from(share)] = true;
        }
    }
}
