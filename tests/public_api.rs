//! Standalone contracts through the same public API available to consumers.

use frivane_geneva::{
    censor::{Censor, PathCensor},
    engine,
    evolve::{fitness::Scenario, ga},
    live::program::{Disposition, Program},
    packet::model::{Direction, Packet},
    Strategy,
};
use rand::{rngs::StdRng, SeedableRng};

fn rng() -> StdRng {
    StdRng::seed_from_u64(7)
}

// Synthetic Ethernet/IPv4/TCP image, using documentation-only addresses.
// Deliberately unchanged checksums also test byte-preserving identity paths.
fn frame() -> Vec<u8> {
    let mut bytes = vec![0; 54];
    bytes[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    bytes[14] = 0x45;
    bytes[16..18].copy_from_slice(&40u16.to_be_bytes());
    bytes[22] = 64;
    bytes[23] = 6;
    bytes[26..30].copy_from_slice(&[192, 0, 2, 1]);
    bytes[30..34].copy_from_slice(&[192, 0, 2, 2]);
    bytes[46] = 0x50;
    bytes[47] = 0x18;
    bytes
}

#[test]
fn model_dsl_round_trip_direction_and_first_match() {
    let strategy =
        Strategy::parse("[IP:ttl:64]-duplicate(,)-| [IP:ttl:64]-drop-| \\/ [IP:ttl:64]-drop-|")
            .unwrap();
    assert_eq!(Strategy::parse(&strategy.to_string()).unwrap(), strategy);
    let outbound = Packet::tcp_data(b"sample");
    let mut inbound = outbound.clone();
    inbound.direction = Direction::Inbound;
    let output = engine::run(&strategy, vec![outbound.clone(), inbound], &mut rng());
    assert_eq!(output, vec![outbound.clone(), outbound]);
}

#[test]
fn destroying_delivery_never_counts_as_model_success() {
    let scenario = Scenario::single(b"GET /secret HTTP/1.1");
    let censor = PathCensor::typical(b"secret");
    assert!(censor.evaluate(&scenario.packets).censored);
    let drop = Strategy::parse("[IP:ttl:64]-drop-| \\/").unwrap();
    let score = frivane_geneva::evolve::fitness::score(&drop, &censor, &scenario, &mut rng());
    assert!(score.evaded);
    assert!(!score.delivered);
    assert!(!score.is_success());
}

#[test]
fn seeded_training_is_reproducible_and_preserves_the_identity_baseline() {
    let scenario = Scenario::single(b"GET /secret HTTP/1.1");
    let censor = PathCensor::typical(b"secret");
    let params = ga::Params {
        population: 4,
        generations: 2,
        initial_depth: 2,
        immigrants: 1,
        ..ga::Params::default()
    };
    let a = ga::evolve(&censor, &scenario, &params, &mut rng());
    let b = ga::evolve(&censor, &scenario, &params, &mut rng());
    assert_eq!(a.best.strategy, b.best.strategy);
    assert_eq!(a.best.score, b.best.score);
    assert_eq!(a.history, b.history);
    assert_eq!(a.generations_run, params.generations);
    let baseline = frivane_geneva::evolve::fitness::score(
        &Strategy::identity(),
        &censor,
        &scenario,
        &mut rng(),
    );
    assert!(a.best.score.value >= baseline.value);
}

#[test]
fn wire_program_uses_all_matching_trees_and_accounts_for_bad_input() {
    let input = frame();
    let mut program = Program::parse("[IP:ttl:64]--| [IP:ttl:64]--| \\/").unwrap();
    assert_eq!(
        program
            .execute_admitted(&input, Direction::Outbound, &mut rng())
            .unwrap(),
        Disposition::Emit(vec![input.clone(), input.clone()]),
    );
    assert_eq!(
        program
            .execute_admitted(&input, Direction::Inbound, &mut rng())
            .unwrap(),
        Disposition::Emit(vec![input]),
    );
    assert!(matches!(
        program
            .execute_admitted(&[], Direction::Inbound, &mut rng())
            .unwrap(),
        Disposition::Discard(_),
    ));
    let counters = program.accounting();
    assert_eq!(counters.admitted, 3);
    assert_eq!(counters.batches, 2);
    assert_eq!(counters.malformed_inbound, 1);
    assert_eq!(counters.malformed_outbound, 0);
    assert_eq!(counters.program_refusals, 0);
}

#[test]
fn wire_admission_rejects_non_ascii_and_oversized_programs() {
    assert!(Program::parse("[IP:ttl:64]-é-|").is_err());
    assert!(Program::parse(&" ".repeat(65537)).is_err());
    assert!(Strategy::parse("[TCP:no_such_field:1]-drop-|").is_err());
}
