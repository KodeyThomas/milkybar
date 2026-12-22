mod common;
#[path = "../src/json.rs"]
#[allow(dead_code)]
mod json;
#[path = "common/old_text.rs"]
mod old_text;

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;

use common::{discover, repo_root, temp_path};
use json::Json;

const SEED: &str = "0x000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
const SECRECY_PREFIX: &str = "error: generated source fails the secrecy check: ";

type Diag = (&'static str, usize, usize);
type OwnedDiag = (String, usize, usize);

#[derive(Clone, Copy)]
enum CheckExpect {
    Pass {
        warnings: &'static [Diag],
    },
    Rejected {
        errors: &'static [Diag],
        warnings: &'static [Diag],
    },
}

#[derive(Clone, Copy)]
enum CompileExpect {
    Pass,
    Secrecy(&'static str),
    Unsupported(&'static str),
    Rejected(Diag),
}

#[derive(Clone, Copy)]
enum RunExpect {
    Pass { header: &'static str },
    Unsupported(Diag),
    Rejected(Diag),
}

#[derive(Clone, Copy)]
enum LangTestExpect {
    Pass { summary: &'static str },
    Rejected(Diag),
}

struct ProtocolExpect {
    path: &'static str,
    check: CheckExpect,
    compile: CompileExpect,
    run: RunExpect,
}

struct LangExpect {
    path: &'static str,
    check: CheckExpect,
    test: LangTestExpect,
}

static PROTOCOL_EXPECTED: &[ProtocolExpect] = &[
    ProtocolExpect {
        path: "examples/bad_ecdh_leak.mb",
        check: CheckExpect::Rejected {
            errors: &[("M0501", 24, 23)],
            warnings: &[],
        },
        compile: CompileExpect::Rejected(("M0501", 24, 23)),
        run: RunExpect::Rejected(("M0501", 24, 23)),
    },
    ProtocolExpect {
        path: "examples/bad_fn_arity.mb",
        check: CheckExpect::Rejected {
            errors: &[("M0403", 10, 20)],
            warnings: &[],
        },
        compile: CompileExpect::Rejected(("M0403", 10, 20)),
        run: RunExpect::Rejected(("M0403", 10, 20)),
    },
    ProtocolExpect {
        path: "examples/bad_fn_capture.mb",
        check: CheckExpect::Rejected {
            errors: &[("M0304", 6, 9)],
            warnings: &[],
        },
        compile: CompileExpect::Rejected(("M0304", 6, 9)),
        run: RunExpect::Rejected(("M0304", 6, 9)),
    },
    ProtocolExpect {
        path: "examples/bad_fn_hash_scalar.mb",
        check: CheckExpect::Rejected {
            errors: &[("M0107", 6, 9)],
            warnings: &[],
        },
        compile: CompileExpect::Rejected(("M0107", 6, 9)),
        run: RunExpect::Rejected(("M0107", 6, 9)),
    },
    ProtocolExpect {
        path: "examples/bad_fn_inv_zero_param.mb",
        check: CheckExpect::Rejected {
            errors: &[("M0405", 7, 13)],
            warnings: &[],
        },
        compile: CompileExpect::Rejected(("M0405", 7, 13)),
        run: RunExpect::Rejected(("M0405", 7, 13)),
    },
    ProtocolExpect {
        path: "examples/bad_fn_nonce_hash_blinded.mb",
        check: CheckExpect::Rejected {
            errors: &[("M0502", 29, 23)],
            warnings: &[],
        },
        compile: CompileExpect::Rejected(("M0502", 29, 23)),
        run: RunExpect::Rejected(("M0502", 29, 23)),
    },
    ProtocolExpect {
        path: "examples/bad_fn_nonce_hash_double.mb",
        check: CheckExpect::Rejected {
            errors: &[("M0502", 31, 23)],
            warnings: &[("M0508", 35, 34)],
        },
        compile: CompileExpect::Rejected(("M0502", 31, 23)),
        run: RunExpect::Rejected(("M0502", 31, 23)),
    },
    ProtocolExpect {
        path: "examples/bad_fn_nonce_hash_linear.mb",
        check: CheckExpect::Rejected {
            errors: &[("M0502", 30, 23)],
            warnings: &[],
        },
        compile: CompileExpect::Rejected(("M0502", 30, 23)),
        run: RunExpect::Rejected(("M0502", 30, 23)),
    },
    ProtocolExpect {
        path: "examples/bad_fn_nonce_hash_revealed.mb",
        check: CheckExpect::Rejected {
            errors: &[("M0502", 27, 23)],
            warnings: &[],
        },
        compile: CompileExpect::Rejected(("M0502", 27, 23)),
        run: RunExpect::Rejected(("M0502", 27, 23)),
    },
    ProtocolExpect {
        path: "examples/bad_fn_nonce_reuse.mb",
        check: CheckExpect::Rejected {
            errors: &[("M0502", 38, 33)],
            warnings: &[],
        },
        compile: CompileExpect::Rejected(("M0502", 38, 33)),
        run: RunExpect::Rejected(("M0502", 38, 33)),
    },
    ProtocolExpect {
        path: "examples/bad_fn_random.mb",
        check: CheckExpect::Rejected {
            errors: &[("M0107", 6, 17)],
            warnings: &[],
        },
        compile: CompileExpect::Rejected(("M0107", 6, 17)),
        run: RunExpect::Rejected(("M0107", 6, 17)),
    },
    ProtocolExpect {
        path: "examples/bad_fn_recursion.mb",
        check: CheckExpect::Rejected {
            errors: &[("M0305", 5, 5)],
            warnings: &[],
        },
        compile: CompileExpect::Rejected(("M0305", 5, 5)),
        run: RunExpect::Rejected(("M0305", 5, 5)),
    },
    ProtocolExpect {
        path: "examples/bad_fn_type_mismatch.mb",
        check: CheckExpect::Rejected {
            errors: &[("M0401", 11, 26)],
            warnings: &[],
        },
        compile: CompileExpect::Rejected(("M0401", 11, 26)),
        run: RunExpect::Rejected(("M0401", 11, 26)),
    },
    ProtocolExpect {
        path: "examples/bad_mask_cancel.mb",
        check: CheckExpect::Rejected {
            errors: &[("M0501", 18, 23)],
            warnings: &[],
        },
        compile: CompileExpect::Rejected(("M0501", 18, 23)),
        run: RunExpect::Rejected(("M0501", 18, 23)),
    },
    ProtocolExpect {
        path: "examples/bad_nonce_reuse.mb",
        check: CheckExpect::Rejected {
            errors: &[("M0502", 34, 29)],
            warnings: &[],
        },
        compile: CompileExpect::Rejected(("M0502", 34, 29)),
        run: RunExpect::Rejected(("M0502", 34, 29)),
    },
    ProtocolExpect {
        path: "examples/bad_secret_leak.mb",
        check: CheckExpect::Rejected {
            errors: &[("M0501", 12, 23)],
            warnings: &[],
        },
        compile: CompileExpect::Rejected(("M0501", 12, 23)),
        run: RunExpect::Rejected(("M0501", 12, 23)),
    },
    ProtocolExpect {
        path: "examples/bad_unblinded_hash.mb",
        check: CheckExpect::Rejected {
            errors: &[("M0501", 15, 23)],
            warnings: &[("M0507", 15, 23)],
        },
        compile: CompileExpect::Rejected(("M0501", 15, 23)),
        run: RunExpect::Rejected(("M0501", 15, 23)),
    },
    ProtocolExpect {
        path: "examples/bad_unknown_var.mb",
        check: CheckExpect::Rejected {
            errors: &[("M0304", 13, 21)],
            warnings: &[],
        },
        compile: CompileExpect::Rejected(("M0304", 13, 21)),
        run: RunExpect::Rejected(("M0304", 13, 21)),
    },
    ProtocolExpect {
        path: "examples/bytes/half_key.mb",
        check: CheckExpect::Pass {
            warnings: &[("M0507", 18, 30), ("M0507", 18, 55)],
        },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol HalfKey",
        },
    },
    ProtocolExpect {
        path: "examples/bytes/halves.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol Halves",
        },
    },
    ProtocolExpect {
        path: "examples/bytes/short_nonce.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol ShortNonce",
        },
    },
    ProtocolExpect {
        path: "examples/bytes/split_key.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol SplitKey",
        },
    },
    ProtocolExpect {
        path: "examples/checks/paired_echo.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol PairedEcho",
        },
    },
    ProtocolExpect {
        path: "examples/commit_reveal.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol CommitReveal",
        },
    },
    ProtocolExpect {
        path: "examples/concurrent/blind_schnorr.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol BlindSchnorr",
        },
    },
    ProtocolExpect {
        path: "examples/concurrent/musig_2of2.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol MuSig2of2",
        },
    },
    ProtocolExpect {
        path: "examples/concurrent/nonce_fold.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol NonceFold",
        },
    },
    ProtocolExpect {
        path: "examples/concurrent/response_sum.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol ResponseSum",
        },
    },
    ProtocolExpect {
        path: "examples/concurrent/unblind_offset.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol OffsetUnblind",
        },
    },
    ProtocolExpect {
        path: "examples/corpus/blind_otp_secure.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol BlindOtpSecure",
        },
    },
    ProtocolExpect {
        path: "examples/corpus/blinding_inv.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol BlindingInv",
        },
    },
    ProtocolExpect {
        path: "examples/corpus/chaum_pedersen.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol ChaumPedersen",
        },
    },
    ProtocolExpect {
        path: "examples/corpus/commit_reveal.mb",
        check: CheckExpect::Pass {
            warnings: &[("M0509", 26, 30)],
        },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol CommitReveal",
        },
    },
    ProtocolExpect {
        path: "examples/corpus/commit_reveal_trusted_ok.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol CommitRevealTrusted",
        },
    },
    ProtocolExpect {
        path: "examples/corpus/dh_mac_hash.mb",
        check: CheckExpect::Pass {
            warnings: &[("M0507", 51, 30), ("M0507", 59, 30)],
        },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol DHMacHash",
        },
    },
    ProtocolExpect {
        path: "examples/corpus/dh_static_key.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol DHStaticKey",
        },
    },
    ProtocolExpect {
        path: "examples/corpus/dh_unauth.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol DHUnauth",
        },
    },
    ProtocolExpect {
        path: "examples/corpus/elgamal_exchange.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol ElGamalExchange",
        },
    },
    ProtocolExpect {
        path: "examples/corpus/fs_challenge_binds_decoy.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol ChallengeBindsDecoy",
        },
    },
    ProtocolExpect {
        path: "examples/corpus/generator_basis_difference_leak.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol GeneratorBasisDifferenceLeak",
        },
    },
    ProtocolExpect {
        path: "examples/corpus/generator_basis_sum_leak.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol GeneratorBasisSumLeak",
        },
    },
    ProtocolExpect {
        path: "examples/corpus/interleaving_dual_confirmation.mb",
        check: CheckExpect::Pass {
            warnings: &[
                ("M0509", 54, 30),
                ("M0507", 54, 55),
                ("M0509", 54, 80),
                ("M0507", 54, 105),
            ],
        },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol InterleavingDualConfirmation",
        },
    },
    ProtocolExpect {
        path: "examples/corpus/kex_identity_point_attack.mb",
        check: CheckExpect::Pass {
            warnings: &[("M0507", 44, 30)],
        },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol KexIdentityPointAttack",
        },
    },
    ProtocolExpect {
        path: "examples/corpus/kex_static_auth_fix_ok.mb",
        check: CheckExpect::Pass {
            warnings: &[("M0507", 59, 30), ("M0507", 67, 30)],
        },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol KexStaticAuthFix",
        },
    },
    ProtocolExpect {
        path: "examples/corpus/key_confusion_unknown_key_share.mb",
        check: CheckExpect::Pass {
            warnings: &[("M0507", 46, 30)],
        },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol KeyConfusionUnknownKeyShare",
        },
    },
    ProtocolExpect {
        path: "examples/corpus/linear_secret_relation_leak.mb",
        check: CheckExpect::Rejected {
            errors: &[("M0502", 26, 41)],
            warnings: &[],
        },
        compile: CompileExpect::Rejected(("M0502", 26, 41)),
        run: RunExpect::Rejected(("M0502", 26, 41)),
    },
    ProtocolExpect {
        path: "examples/corpus/multiple_generators_distinct.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol MultipleGeneratorsDistinct",
        },
    },
    ProtocolExpect {
        path: "examples/corpus/multiple_generators_mask_trap.mb",
        check: CheckExpect::Pass {
            warnings: &[("M0507", 32, 30)],
        },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol MultipleGeneratorsMaskTrap",
        },
    },
    ProtocolExpect {
        path: "examples/corpus/nonce_bias_two_equations.mb",
        check: CheckExpect::Rejected {
            errors: &[("M0501", 44, 53)],
            warnings: &[("M0506", 27, 22)],
        },
        compile: CompileExpect::Rejected(("M0501", 44, 53)),
        run: RunExpect::Rejected(("M0501", 44, 53)),
    },
    ProtocolExpect {
        path: "examples/corpus/nonce_deterministic_reuse.mb",
        check: CheckExpect::Rejected {
            errors: &[("M0501", 41, 29)],
            warnings: &[("M0506", 30, 26), ("M0507", 41, 29)],
        },
        compile: CompileExpect::Rejected(("M0501", 41, 29)),
        run: RunExpect::Rejected(("M0501", 41, 29)),
    },
    ProtocolExpect {
        path: "examples/corpus/nonce_fixed_zero.mb",
        check: CheckExpect::Rejected {
            errors: &[("M0501", 37, 29)],
            warnings: &[],
        },
        compile: CompileExpect::Rejected(("M0501", 37, 29)),
        run: RunExpect::Rejected(("M0501", 37, 29)),
    },
    ProtocolExpect {
        path: "examples/corpus/nonce_reuse.mb",
        check: CheckExpect::Rejected {
            errors: &[("M0502", 42, 53)],
            warnings: &[],
        },
        compile: CompileExpect::Rejected(("M0502", 42, 53)),
        run: RunExpect::Rejected(("M0502", 42, 53)),
    },
    ProtocolExpect {
        path: "examples/corpus/nonce_reuse_cross_session_role.mb",
        check: CheckExpect::Rejected {
            errors: &[("M0502", 38, 29)],
            warnings: &[],
        },
        compile: CompileExpect::Rejected(("M0502", 38, 29)),
        run: RunExpect::Rejected(("M0502", 38, 29)),
    },
    ProtocolExpect {
        path: "examples/corpus/okamoto.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol Okamoto",
        },
    },
    ProtocolExpect {
        path: "examples/corpus/or_proof.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol ORProof",
        },
    },
    ProtocolExpect {
        path: "examples/corpus/or_proof_hvzk_inexpressible.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol ORProofHVZK",
        },
    },
    ProtocolExpect {
        path: "examples/corpus/pedersen_commitment_rerandomize.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol PedersenCommitmentRerandomize",
        },
    },
    ProtocolExpect {
        path: "examples/corpus/pedersen_hiding.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol PedersenHiding",
        },
    },
    ProtocolExpect {
        path: "examples/corpus/pedersen_opening.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol PedersenOpening",
        },
    },
    ProtocolExpect {
        path: "examples/corpus/prod3_leak.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol Prod3Leak",
        },
    },
    ProtocolExpect {
        path: "examples/corpus/product_row_single.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol ProductRowSingle",
        },
    },
    ProtocolExpect {
        path: "examples/corpus/product_rows_unknown_factor.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol ProductRowsUnknownFactor",
        },
    },
    ProtocolExpect {
        path: "examples/corpus/ratio_composite_divisor.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol RatioCompositeDivisor",
        },
    },
    ProtocolExpect {
        path: "examples/corpus/reflection_role_bound_fix_ok.mb",
        check: CheckExpect::Pass {
            warnings: &[("M0507", 48, 30), ("M0507", 56, 30)],
        },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol ReflectionRoleBoundFix",
        },
    },
    ProtocolExpect {
        path: "examples/corpus/reflection_symmetric.mb",
        check: CheckExpect::Pass {
            warnings: &[("M0507", 63, 30), ("M0507", 71, 30)],
        },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol ReflectionSymmetric",
        },
    },
    ProtocolExpect {
        path: "examples/corpus/reflection_tag_confirmation.mb",
        check: CheckExpect::Pass {
            warnings: &[("M0509", 52, 30), ("M0507", 52, 55), ("M0507", 60, 30)],
        },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol ReflectionTagConfirmation",
        },
    },
    ProtocolExpect {
        path: "examples/corpus/replay_fiat_shamir.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol ReplayFiatShamir",
        },
    },
    ProtocolExpect {
        path: "examples/corpus/replay_fs_verifier_nonce_ok.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol ReplayFSVerifierNonceOk",
        },
    },
    ProtocolExpect {
        path: "examples/corpus/schnorr_fiat_shamir.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol SchnorrFiatShamir",
        },
    },
    ProtocolExpect {
        path: "examples/corpus/schnorr_interactive.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol SchnorrInteractive",
        },
    },
    ProtocolExpect {
        path: "examples/corpus/trap_nonce_point_reuse.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol TrapNoncePointReuse",
        },
    },
    ProtocolExpect {
        path: "examples/corpus/trap_point_dlog.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol TrapPointDlog",
        },
    },
    ProtocolExpect {
        path: "examples/corpus/trap_salted_commit.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol TrapSaltedCommit",
        },
    },
    ProtocolExpect {
        path: "examples/corpus/trap_two_fresh_nonces.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol TrapTwoFreshNonces",
        },
    },
    ProtocolExpect {
        path: "examples/corpus/vacuous_corrupt_goal.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol VacuousCorruptGoal",
        },
    },
    ProtocolExpect {
        path: "examples/corpus/vacuous_empty_verify.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol VacuousEmptyVerify",
        },
    },
    ProtocolExpect {
        path: "examples/corpus/vacuous_verify_commuted_tautology.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol VacuousVerifyCommutedTautology",
        },
    },
    ProtocolExpect {
        path: "examples/corpus/vacuous_verify_tautology.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol VacuousVerifyTautology",
        },
    },
    ProtocolExpect {
        path: "examples/corpus/weak_fiat_shamir.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol WeakFiatShamir",
        },
    },
    ProtocolExpect {
        path: "examples/corpus/weak_fs_alias_challenge.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol WeakFsAliasChallenge",
        },
    },
    ProtocolExpect {
        path: "examples/corpus/weak_fs_challenge_before_commit.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol WeakFSChallengeBeforeCommit",
        },
    },
    ProtocolExpect {
        path: "examples/corpus/weak_fs_constant_challenge.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol WeakFSConstantChallenge",
        },
    },
    ProtocolExpect {
        path: "examples/corpus/weak_fs_missing_message_binding.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol WeakFSMissingMessageBinding",
        },
    },
    ProtocolExpect {
        path: "examples/corpus/weak_fs_random_mask.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol WeakFsRandomMask",
        },
    },
    ProtocolExpect {
        path: "examples/corpus/weak_fs_statement_not_bound_random.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol WeakFsStatementNotBoundRandom",
        },
    },
    ProtocolExpect {
        path: "examples/corpus/weak_fs_wrapped_challenge.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol WeakFsWrappedChallenge",
        },
    },
    ProtocolExpect {
        path: "examples/diffie_hellman.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol DiffieHellman",
        },
    },
    ProtocolExpect {
        path: "examples/docs/chaum_pedersen.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol ChaumPedersen",
        },
    },
    ProtocolExpect {
        path: "examples/docs/constant_challenge.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol ConstantChallenge",
        },
    },
    ProtocolExpect {
        path: "examples/docs/corrupt_goal.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol CorruptGoal",
        },
    },
    ProtocolExpect {
        path: "examples/docs/dh_mac_hash.mb",
        check: CheckExpect::Pass {
            warnings: &[("M0507", 40, 30), ("M0507", 48, 30)],
        },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol DHMacHash",
        },
    },
    ProtocolExpect {
        path: "examples/docs/elgamal_exchange.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol ElGamalExchange",
        },
    },
    ProtocolExpect {
        path: "examples/docs/pedersen_hiding.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol PedersenHiding",
        },
    },
    ProtocolExpect {
        path: "examples/docs/pedersen_opening.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol PedersenOpening",
        },
    },
    ProtocolExpect {
        path: "examples/docs/replay_fiat_shamir.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol ReplayFiatShamir",
        },
    },
    ProtocolExpect {
        path: "examples/docs/trap_salted_commit.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol TrapSaltedCommit",
        },
    },
    ProtocolExpect {
        path: "examples/docs/unsupported_goals.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol UnsupportedGoals",
        },
    },
    ProtocolExpect {
        path: "examples/docs/vacuous_verify.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol VacuousVerify",
        },
    },
    ProtocolExpect {
        path: "examples/docs/weak_fiat_shamir.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol WeakFiatShamir",
        },
    },
    ProtocolExpect {
        path: "examples/fn_macro.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol SchnorrFnMacro",
        },
    },
    ProtocolExpect {
        path: "examples/fn_macro_assert_dlog.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol FnMacroAssertDlog",
        },
    },
    ProtocolExpect {
        path: "examples/fn_macro_combine_alias.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol FnMacroCombineAlias",
        },
    },
    ProtocolExpect {
        path: "examples/fn_macro_commit_named_arg.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol FnMacroCommitNamedArg",
        },
    },
    ProtocolExpect {
        path: "examples/fn_macro_hash_dlog_gen.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol FnMacroHashDlogGen",
        },
    },
    ProtocolExpect {
        path: "examples/fn_macro_hash_secret_tweak.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol FnMacroHashSecretTweak",
        },
    },
    ProtocolExpect {
        path: "examples/fn_macro_named_result_reveal.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol FnMacroNamedResultReveal",
        },
    },
    ProtocolExpect {
        path: "examples/fn_macro_named_result_unrevealed.mb",
        check: CheckExpect::Pass {
            warnings: &[("M0508", 26, 27)],
        },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol FnMacroNamedResultUnrevealed",
        },
    },
    ProtocolExpect {
        path: "examples/fn_macro_nonce_hash_blind.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol FnMacroNonceHashBlind",
        },
    },
    ProtocolExpect {
        path: "examples/goals/bad_ecdh_leak.mb",
        check: CheckExpect::Rejected {
            errors: &[("M0501", 24, 23)],
            warnings: &[],
        },
        compile: CompileExpect::Rejected(("M0501", 24, 23)),
        run: RunExpect::Rejected(("M0501", 24, 23)),
    },
    ProtocolExpect {
        path: "examples/goals/bad_mask_cancel.mb",
        check: CheckExpect::Rejected {
            errors: &[("M0501", 18, 23)],
            warnings: &[],
        },
        compile: CompileExpect::Rejected(("M0501", 18, 23)),
        run: RunExpect::Rejected(("M0501", 18, 23)),
    },
    ProtocolExpect {
        path: "examples/goals/bad_nonce_reuse.mb",
        check: CheckExpect::Rejected {
            errors: &[("M0502", 32, 53)],
            warnings: &[],
        },
        compile: CompileExpect::Rejected(("M0502", 32, 53)),
        run: RunExpect::Rejected(("M0502", 32, 53)),
    },
    ProtocolExpect {
        path: "examples/goals/blind_schnorr.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol BlindSchnorr",
        },
    },
    ProtocolExpect {
        path: "examples/goals/commit_reveal.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol CommitReveal",
        },
    },
    ProtocolExpect {
        path: "examples/goals/diffie_hellman.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol DiffieHellman",
        },
    },
    ProtocolExpect {
        path: "examples/goals/half_aggregate.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol HalfAggregate",
        },
    },
    ProtocolExpect {
        path: "examples/goals/musig_2of2.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol MuSig2of2",
        },
    },
    ProtocolExpect {
        path: "examples/goals/schnorr.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol Schnorr",
        },
    },
    ProtocolExpect {
        path: "examples/goals/schnorr_fiat_shamir.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol SchnorrFS",
        },
    },
    ProtocolExpect {
        path: "examples/goals/two_signers.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol TwoSigners",
        },
    },
    ProtocolExpect {
        path: "examples/goals/unbound_echo.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol Echo",
        },
    },
    ProtocolExpect {
        path: "examples/goals/unsound_no_challenge.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol NoChallenge",
        },
    },
    ProtocolExpect {
        path: "examples/groups/commit_reveal_secp256k1.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol CommitReveal",
        },
    },
    ProtocolExpect {
        path: "examples/groups/diffie_hellman_secp256k1.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol DiffieHellman",
        },
    },
    ProtocolExpect {
        path: "examples/groups/schnorr_secp256k1.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol Schnorr",
        },
    },
    ProtocolExpect {
        path: "examples/heldout/p01_inv_mask.mb",
        check: CheckExpect::Rejected {
            errors: &[("M0501", 6, 83)],
            warnings: &[],
        },
        compile: CompileExpect::Rejected(("M0501", 6, 83)),
        run: RunExpect::Rejected(("M0501", 6, 83)),
    },
    ProtocolExpect {
        path: "examples/heldout/p02_product.mb",
        check: CheckExpect::Rejected {
            errors: &[("M0501", 6, 78)],
            warnings: &[],
        },
        compile: CompileExpect::Rejected(("M0501", 6, 78)),
        run: RunExpect::Rejected(("M0501", 6, 78)),
    },
    ProtocolExpect {
        path: "examples/heldout/p03_related_nonce.mb",
        check: CheckExpect::Rejected {
            errors: &[("M0502", 8, 82)],
            warnings: &[("M0506", 6, 86)],
        },
        compile: CompileExpect::Rejected(("M0502", 8, 82)),
        run: RunExpect::Rejected(("M0502", 8, 82)),
    },
    ProtocolExpect {
        path: "examples/heldout/p04_kdf_public.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol P",
        },
    },
    ProtocolExpect {
        path: "examples/heldout/p05_shares.mb",
        check: CheckExpect::Rejected {
            errors: &[("M0501", 6, 81)],
            warnings: &[],
        },
        compile: CompileExpect::Rejected(("M0501", 6, 81)),
        run: RunExpect::Rejected(("M0501", 6, 81)),
    },
    ProtocolExpect {
        path: "examples/heldout/p06_mitm_dh.mb",
        check: CheckExpect::Pass {
            warnings: &[("M0507", 8, 146)],
        },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol P",
        },
    },
    ProtocolExpect {
        path: "examples/heldout/p07_hash_of_wire_secret.mb",
        check: CheckExpect::Rejected {
            errors: &[("M0501", 7, 72)],
            warnings: &[],
        },
        compile: CompileExpect::Rejected(("M0501", 7, 72)),
        run: RunExpect::Rejected(("M0501", 7, 72)),
    },
    ProtocolExpect {
        path: "examples/heldout/p08_point_secret_scalar_mult.mb",
        check: CheckExpect::Rejected {
            errors: &[("M0503", 7, 29)],
            warnings: &[],
        },
        compile: CompileExpect::Rejected(("M0503", 7, 29)),
        run: RunExpect::Rejected(("M0503", 7, 29)),
    },
    ProtocolExpect {
        path: "examples/heldout/p09_cross_session_nonce.mb",
        check: CheckExpect::Rejected {
            errors: &[("M0501", 7, 45)],
            warnings: &[],
        },
        compile: CompileExpect::Rejected(("M0501", 7, 45)),
        run: RunExpect::Rejected(("M0501", 7, 45)),
    },
    ProtocolExpect {
        path: "examples/heldout/p10_inv_eq.mb",
        check: CheckExpect::Rejected {
            errors: &[("M0501", 6, 44)],
            warnings: &[],
        },
        compile: CompileExpect::Rejected(("M0501", 6, 44)),
        run: RunExpect::Rejected(("M0501", 6, 44)),
    },
    ProtocolExpect {
        path: "examples/heldout/p11_square.mb",
        check: CheckExpect::Rejected {
            errors: &[("M0501", 6, 69)],
            warnings: &[],
        },
        compile: CompileExpect::Rejected(("M0501", 6, 69)),
        run: RunExpect::Rejected(("M0501", 6, 69)),
    },
    ProtocolExpect {
        path: "examples/heldout/q01_inv_plus.mb",
        check: CheckExpect::Rejected {
            errors: &[("M0501", 4, 83)],
            warnings: &[],
        },
        compile: CompileExpect::Rejected(("M0501", 4, 83)),
        run: RunExpect::Rejected(("M0501", 4, 83)),
    },
    ProtocolExpect {
        path: "examples/heldout/q02_inv_sum.mb",
        check: CheckExpect::Rejected {
            errors: &[("M0501", 4, 83)],
            warnings: &[],
        },
        compile: CompileExpect::Rejected(("M0501", 4, 83)),
        run: RunExpect::Rejected(("M0501", 4, 83)),
    },
    ProtocolExpect {
        path: "examples/heldout/q03_ecdsa_nonce_reuse.mb",
        check: CheckExpect::Rejected {
            errors: &[("M0501", 7, 49), ("M0501", 7, 61)],
            warnings: &[],
        },
        compile: CompileExpect::Rejected(("M0501", 7, 49)),
        run: RunExpect::Rejected(("M0501", 7, 49)),
    },
    ProtocolExpect {
        path: "examples/heldout/q04_seed_reveal.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol P",
        },
    },
    ProtocolExpect {
        path: "examples/heldout/q05_hash_pad_dh.mb",
        check: CheckExpect::Rejected {
            errors: &[("M0501", 6, 73)],
            warnings: &[("M0507", 6, 73)],
        },
        compile: CompileExpect::Rejected(("M0501", 6, 73)),
        run: RunExpect::Rejected(("M0501", 6, 73)),
    },
    ProtocolExpect {
        path: "examples/heldout/q06_point_secret.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol P",
        },
    },
    ProtocolExpect {
        path: "examples/heldout/q07_double_hash.mb",
        check: CheckExpect::Pass {
            warnings: &[("M0507", 4, 95)],
        },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol P",
        },
    },
    ProtocolExpect {
        path: "examples/heldout/q08_xor_like.mb",
        check: CheckExpect::Rejected {
            errors: &[("M0501", 4, 62), ("M0501", 4, 74)],
            warnings: &[],
        },
        compile: CompileExpect::Rejected(("M0501", 4, 62)),
        run: RunExpect::Rejected(("M0501", 4, 62)),
    },
    ProtocolExpect {
        path: "examples/heldout/q09_point_dl.mb",
        check: CheckExpect::Rejected {
            errors: &[("M0504", 5, 27)],
            warnings: &[],
        },
        compile: CompileExpect::Rejected(("M0504", 5, 27)),
        run: RunExpect::Rejected(("M0504", 5, 27)),
    },
    ProtocolExpect {
        path: "examples/heldout/q10_challenge_resp_auth.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol P",
        },
    },
    ProtocolExpect {
        path: "examples/heldout/q11_no_nonce_auth.mb",
        check: CheckExpect::Pass {
            warnings: &[("M0801", 7, 3)],
        },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol P",
        },
    },
    ProtocolExpect {
        path: "examples/heldout/r01_public_dh_tag.mb",
        check: CheckExpect::Pass {
            warnings: &[("M0506", 6, 25)],
        },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol P",
        },
    },
    ProtocolExpect {
        path: "examples/heldout/r02_unbound_field.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol P",
        },
    },
    ProtocolExpect {
        path: "examples/heldout/r03_linear_tag.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol P",
        },
    },
    ProtocolExpect {
        path: "examples/heldout/r04_point_tag.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol P",
        },
    },
    ProtocolExpect {
        path: "examples/heldout/r05_mult_tag.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol P",
        },
    },
    ProtocolExpect {
        path: "examples/heldout/r06_inv_tag.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol P",
        },
    },
    ProtocolExpect {
        path: "examples/heldout/r07_two_step_relay.mb",
        check: CheckExpect::Pass {
            warnings: &[("M0507", 6, 102)],
        },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol P",
        },
    },
    ProtocolExpect {
        path: "examples/heldout/r08_dh_mac_bound_tag.mb",
        check: CheckExpect::Pass {
            warnings: &[("M0507", 6, 110)],
        },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol P",
        },
    },
    ProtocolExpect {
        path: "examples/primitives/hash_commit.mb",
        check: CheckExpect::Pass {
            warnings: &[("M0508", 26, 30)],
        },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol HashCommit",
        },
    },
    ProtocolExpect {
        path: "examples/primitives/hash_commit_group.mb",
        check: CheckExpect::Pass {
            warnings: &[("M0508", 27, 30)],
        },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol HashCommitGroup",
        },
    },
    ProtocolExpect {
        path: "examples/primitives/kdf_confusion.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Secrecy("the `public` value depends on a secret"),
        run: RunExpect::Pass {
            header: "protocol KdfConfusion",
        },
    },
    ProtocolExpect {
        path: "examples/primitives/kdf_labels.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Secrecy("the `public` value depends on a secret"),
        run: RunExpect::Pass {
            header: "protocol KdfLabels",
        },
    },
    ProtocolExpect {
        path: "examples/primitives/kem_static.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol KemStatic",
        },
    },
    ProtocolExpect {
        path: "examples/primitives/kem_static_mlkem.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Unsupported(
            "error[M1001]: `kem Q` (ml_kem_768) has no VM implementation: ML-KEM stays symbolic (WS20 part a decision 5)",
        ),
        run: RunExpect::Unsupported(("M1001", 13, 5)),
    },
    ProtocolExpect {
        path: "examples/primitives/kem_unsigned.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol KemUnsigned",
        },
    },
    ProtocolExpect {
        path: "examples/primitives/nonce_reuse.mb",
        check: CheckExpect::Pass {
            warnings: &[("M0502", 29, 31)],
        },
        compile: CompileExpect::Secrecy("the `public` value depends on a secret"),
        run: RunExpect::Pass {
            header: "protocol NonceReuse",
        },
    },
    ProtocolExpect {
        path: "examples/primitives/psk_channel.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Secrecy("the `public` value depends on a secret"),
        run: RunExpect::Pass {
            header: "protocol PskChannel",
        },
    },
    ProtocolExpect {
        path: "examples/primitives/psk_corrupt.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Secrecy("the `public` value depends on a secret"),
        run: RunExpect::Pass {
            header: "protocol PskCorrupt",
        },
    },
    ProtocolExpect {
        path: "examples/primitives/signed_dh.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol SignedDh",
        },
    },
    ProtocolExpect {
        path: "examples/primitives/signed_dh_bip340.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Secrecy(
            "a secret argument reaches the `if` condition in `std/bip340.mb::bip340_challenge`",
        ),
        run: RunExpect::Pass {
            header: "protocol SignedDh",
        },
    },
    ProtocolExpect {
        path: "examples/primitives/signed_kem.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol SignedKem",
        },
    },
    ProtocolExpect {
        path: "examples/primitives/signed_kem_ecdsa.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Unsupported(
            "error[M1001]: `ecdsa_secp256k1` has no VM implementation: its DER signatures have no fixed length, and its theory is best-effort, so its attacks stay UNKNOWN",
        ),
        run: RunExpect::Unsupported(("M1001", 13, 21)),
    },
    ProtocolExpect {
        path: "examples/primitives/unbound_dh.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol UnboundDh",
        },
    },
    ProtocolExpect {
        path: "examples/primitives/unbound_dh_bip340.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol UnboundDh",
        },
    },
    ProtocolExpect {
        path: "examples/schnorr.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol Schnorr",
        },
    },
    ProtocolExpect {
        path: "examples/state/ratchet.mb",
        check: CheckExpect::Pass {
            warnings: &[("M0507", 24, 30)],
        },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol Ratchet",
        },
    },
    ProtocolExpect {
        path: "examples/state/sequence.mb",
        check: CheckExpect::Pass {
            warnings: &[("M0801", 38, 5)],
        },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol Sequence",
        },
    },
    ProtocolExpect {
        path: "examples/state/sequence_unchecked.mb",
        check: CheckExpect::Pass {
            warnings: &[("M0801", 36, 5)],
        },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol SequenceUnchecked",
        },
    },
    ProtocolExpect {
        path: "examples/timed/corrupt_after.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol CorruptAfter",
        },
    },
    ProtocolExpect {
        path: "examples/timed/forward_secrecy.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol ForwardSecrecy",
        },
    },
    ProtocolExpect {
        path: "examples/timed/healing.mb",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol Healing",
        },
    },
    ProtocolExpect {
        path: "examples/unified/approval.mb",
        check: CheckExpect::Rejected {
            errors: &[("M0101", 1, 1)],
            warnings: &[],
        },
        compile: CompileExpect::Rejected(("M0101", 1, 1)),
        run: RunExpect::Rejected(("M0101", 1, 1)),
    },
    ProtocolExpect {
        path: "examples/unified/approval_imported.mb",
        check: CheckExpect::Rejected {
            errors: &[("M0101", 1, 1)],
            warnings: &[],
        },
        compile: CompileExpect::Rejected(("M0101", 1, 1)),
        run: RunExpect::Rejected(("M0101", 1, 1)),
    },
    ProtocolExpect {
        path: "examples/unified/checkout.mb",
        check: CheckExpect::Rejected {
            errors: &[("M0004", 9, 31), ("M0004", 9, 32), ("M0004", 39, 12)],
            warnings: &[],
        },
        compile: CompileExpect::Rejected(("M0004", 9, 31)),
        run: RunExpect::Rejected(("M0004", 9, 31)),
    },
    ProtocolExpect {
        path: "examples/unified/commit_reveal.mb",
        check: CheckExpect::Rejected {
            errors: &[
                ("M0004", 64, 16),
                ("M0004", 79, 16),
                ("M0004", 89, 16),
                ("M0004", 104, 12),
            ],
            warnings: &[],
        },
        compile: CompileExpect::Rejected(("M0004", 64, 16)),
        run: RunExpect::Rejected(("M0004", 64, 16)),
    },
    ProtocolExpect {
        path: "examples/unified/jobs.mb",
        check: CheckExpect::Rejected {
            errors: &[("M0101", 1, 1)],
            warnings: &[],
        },
        compile: CompileExpect::Rejected(("M0101", 1, 1)),
        run: RunExpect::Rejected(("M0101", 1, 1)),
    },
    ProtocolExpect {
        path: "examples/unified/packed.mb",
        check: CheckExpect::Rejected {
            errors: &[("M0101", 1, 1)],
            warnings: &[],
        },
        compile: CompileExpect::Rejected(("M0101", 1, 1)),
        run: RunExpect::Rejected(("M0101", 1, 1)),
    },
    ProtocolExpect {
        path: "examples/unified/pairing.mb",
        check: CheckExpect::Rejected {
            errors: &[
                ("M0004", 65, 29),
                ("M0004", 68, 37),
                ("M0004", 74, 27),
                ("M0004", 74, 28),
                ("M0004", 109, 12),
            ],
            warnings: &[],
        },
        compile: CompileExpect::Rejected(("M0004", 65, 29)),
        run: RunExpect::Rejected(("M0004", 65, 29)),
    },
    ProtocolExpect {
        path: "examples/unified/quorum.mb",
        check: CheckExpect::Rejected {
            errors: &[("M0004", 24, 12)],
            warnings: &[],
        },
        compile: CompileExpect::Rejected(("M0004", 24, 12)),
        run: RunExpect::Rejected(("M0004", 24, 12)),
    },
    ProtocolExpect {
        path: "examples/unified/quota.mb",
        check: CheckExpect::Rejected {
            errors: &[("M0004", 31, 12)],
            warnings: &[],
        },
        compile: CompileExpect::Rejected(("M0004", 31, 12)),
        run: RunExpect::Rejected(("M0004", 31, 12)),
    },
    ProtocolExpect {
        path: "examples/unified/raffle.mb",
        check: CheckExpect::Rejected {
            errors: &[("M0004", 2, 19)],
            warnings: &[],
        },
        compile: CompileExpect::Rejected(("M0004", 2, 19)),
        run: RunExpect::Rejected(("M0004", 2, 19)),
    },
    ProtocolExpect {
        path: "examples/unified/reconstruct.mb",
        check: CheckExpect::Rejected {
            errors: &[
                ("M0004", 46, 27),
                ("M0004", 46, 28),
                ("M0004", 51, 60),
                ("M0004", 74, 16),
                ("M0004", 102, 12),
            ],
            warnings: &[],
        },
        compile: CompileExpect::Rejected(("M0004", 46, 27)),
        run: RunExpect::Rejected(("M0004", 46, 27)),
    },
    ProtocolExpect {
        path: "examples/unified/ring_lwe.mb",
        check: CheckExpect::Rejected {
            errors: &[("M0004", 39, 26), ("M0004", 39, 27)],
            warnings: &[],
        },
        compile: CompileExpect::Rejected(("M0004", 39, 26)),
        run: RunExpect::Rejected(("M0004", 39, 26)),
    },
    ProtocolExpect {
        path: "examples/unified/rules.mb",
        check: CheckExpect::Rejected {
            errors: &[("M0101", 1, 1)],
            warnings: &[],
        },
        compile: CompileExpect::Rejected(("M0101", 1, 1)),
        run: RunExpect::Rejected(("M0101", 1, 1)),
    },
    ProtocolExpect {
        path: "examples/unified/schnorr.mb",
        check: CheckExpect::Rejected {
            errors: &[("M0004", 83, 12)],
            warnings: &[],
        },
        compile: CompileExpect::Rejected(("M0004", 83, 12)),
        run: RunExpect::Rejected(("M0004", 83, 12)),
    },
    ProtocolExpect {
        path: "examples/unified/shares.mb",
        check: CheckExpect::Rejected {
            errors: &[("M0004", 10, 36)],
            warnings: &[],
        },
        compile: CompileExpect::Rejected(("M0004", 10, 36)),
        run: RunExpect::Rejected(("M0004", 10, 36)),
    },
    ProtocolExpect {
        path: "examples/unified/small_cap.mb",
        check: CheckExpect::Rejected {
            errors: &[("M0101", 1, 1)],
            warnings: &[],
        },
        compile: CompileExpect::Rejected(("M0101", 1, 1)),
        run: RunExpect::Rejected(("M0101", 1, 1)),
    },
    ProtocolExpect {
        path: "examples/unified/transfer.mb",
        check: CheckExpect::Rejected {
            errors: &[("M0004", 2, 44)],
            warnings: &[],
        },
        compile: CompileExpect::Rejected(("M0004", 2, 44)),
        run: RunExpect::Rejected(("M0004", 2, 44)),
    },
];

static LANG_EXPECTED: &[LangExpect] = &[
    LangExpect {
        path: "examples/lang/keccak_f.mb",
        check: CheckExpect::Pass { warnings: &[] },
        test: LangTestExpect::Pass {
            summary: "summary: 1/1 file(s) passed, 2 test(s) passed, 0 failed",
        },
    },
    LangExpect {
        path: "examples/lang/keccak_flat.mb",
        check: CheckExpect::Pass { warnings: &[] },
        test: LangTestExpect::Pass {
            summary: "summary: 1/1 file(s) passed, 2 test(s) passed, 0 failed",
        },
    },
    LangExpect {
        path: "examples/lang/modmul256.mb",
        check: CheckExpect::Pass { warnings: &[] },
        test: LangTestExpect::Pass {
            summary: "summary: 1/1 file(s) passed, 5 test(s) passed, 0 failed",
        },
    },
    LangExpect {
        path: "examples/lang/modmul256_ct.mb",
        check: CheckExpect::Pass { warnings: &[] },
        test: LangTestExpect::Pass {
            summary: "summary: 1/1 file(s) passed, 5 test(s) passed, 0 failed",
        },
    },
];

struct CheckOutcome {
    exit: Option<i32>,
    ok: bool,
    errors: Vec<OwnedDiag>,
    warnings: Vec<OwnedDiag>,
}

enum CheckObserved {
    Observed(CheckOutcome),
    Unrecognized(String),
}

enum StageOutcome {
    Passed,
    PassedHeader(String),
    Secrecy(String),
    Unsupported(String),
    UnsupportedDiag(OwnedDiag),
    Rejected(OwnedDiag),
    Skipped,
    Unrecognized(String),
}

struct ProtocolObserved {
    check: CheckObserved,
    compile: StageOutcome,
    run: StageOutcome,
}

struct LangObserved {
    check: CheckObserved,
    test: StageOutcome,
}

enum Observed {
    Protocol(ProtocolObserved),
    Lang(LangObserved),
}

fn run_cli(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_milkybar"))
        .current_dir(repo_root())
        .args(args)
        .output()
        .expect("run milkybar")
}

fn field_str<'a>(record: &'a Json, key: &str) -> Option<&'a str> {
    record.get(key).ok()?.str().ok()
}

fn field_num(record: &Json, key: &str) -> Option<u64> {
    record.get(key).ok()?.num().ok()
}

fn field_bool(record: &Json, key: &str) -> Option<bool> {
    match record.get(key).ok()? {
        Json::Bool(b) => Some(*b),
        _ => None,
    }
}

fn parse_check(output: &Output) -> CheckObserved {
    let unrecognized = |why: String| CheckObserved::Unrecognized(why);
    let Ok(text) = std::str::from_utf8(&output.stdout) else {
        return unrecognized("check stdout is not UTF-8".into());
    };
    let mut errors = Vec::new();
    let mut warnings = Vec::new();
    let mut summary: Option<(bool, u64, u64)> = None;
    let mut last_was_summary = false;
    for line in text.lines() {
        if line.is_empty() {
            return unrecognized("blank line in check JSONL".into());
        }
        let Ok(record) = Json::parse(line) else {
            return unrecognized(format!("unparseable check JSONL line: {line}"));
        };
        if field_num(&record, "v") != Some(1) {
            return unrecognized(format!("check JSONL record without v:1: {line}"));
        }
        match field_str(&record, "kind") {
            Some("diagnostic") => {
                last_was_summary = false;
                let Some((severity, code, line, column)) = field_str(&record, "severity")
                    .zip(field_str(&record, "code"))
                    .and_then(|(severity, code)| {
                        field_num(&record, "line")
                            .zip(field_num(&record, "column"))
                            .map(|(line, column)| (severity, code, line, column))
                    })
                else {
                    return unrecognized(format!("diagnostic record missing fields: {line}"));
                };
                let entry = (code.to_string(), line as usize, column as usize);
                match severity {
                    "error" => errors.push(entry),
                    "warning" => warnings.push(entry),
                    other => {
                        return unrecognized(format!("diagnostic with severity {other}: {line}"));
                    }
                }
            }
            Some("note") => last_was_summary = false,
            Some("summary") => {
                let Some(value) = field_bool(&record, "ok")
                    .zip(field_num(&record, "errors"))
                    .zip(field_num(&record, "warnings"))
                    .map(|((ok, errors), warnings)| (ok, errors, warnings))
                else {
                    return unrecognized(format!("summary record missing fields: {line}"));
                };
                if summary.is_some() {
                    return unrecognized("duplicate summary record in check JSONL".into());
                }
                summary = Some(value);
                last_was_summary = true;
            }
            Some(other) => return unrecognized(format!("unexpected check JSONL kind {other}")),
            None => return unrecognized(format!("check JSONL record without kind: {line}")),
        }
    }
    let Some((ok, summary_errors, summary_warnings)) = summary else {
        return unrecognized("check JSONL has no summary record".into());
    };
    if !last_was_summary {
        return unrecognized("check JSONL summary is not the last record".into());
    }
    if summary_errors != errors.len() as u64 || summary_warnings != warnings.len() as u64 {
        return unrecognized(format!(
            "summary counts {summary_errors} error(s) and {summary_warnings} warning(s), \
             diagnostics list {} error(s) and {} warning(s)",
            errors.len(),
            warnings.len()
        ));
    }
    if ok != errors.is_empty() {
        return unrecognized(format!(
            "summary ok={ok} but {} error diagnostic(s) were listed",
            errors.len()
        ));
    }
    CheckObserved::Observed(CheckOutcome {
        exit: output.status.code(),
        ok,
        errors,
        warnings,
    })
}

fn observe_check(args: &[&str]) -> CheckObserved {
    parse_check(&run_cli(args))
}

fn manifest_written(dir: &Path) -> bool {
    fs::read_dir(dir)
        .into_iter()
        .flatten()
        .filter_map(Result::ok)
        .any(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .ends_with(".manifest.json")
        })
}

fn first_line(text: &str) -> String {
    text.lines().next().unwrap_or("(no output)").to_string()
}

fn first_error(stderr: &str) -> Option<OwnedDiag> {
    let mut lines = stderr.lines();
    while let Some(line) = lines.next() {
        let Some(rest) = line.strip_prefix("error[") else {
            continue;
        };
        let (code, _) = rest.split_once(']')?;
        for next in lines.by_ref().take(2) {
            let Some(rest) = next.trim_start().strip_prefix("--> ") else {
                continue;
            };
            let mut parts = rest.rsplit(':');
            let col: usize = parts.next()?.parse().ok()?;
            let line: usize = parts.next()?.parse().ok()?;
            return Some((code.to_string(), line, col));
        }
        return None;
    }
    None
}

fn observe_compile(path: &str) -> StageOutcome {
    let dir = temp_path("baseline", "compile");
    let out_arg = dir.to_string_lossy().into_owned();
    let out = run_cli(&["compile", path, "--profile", "default", "--out", &out_arg]);
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    let outcome = if out.status.success() {
        if manifest_written(&dir) {
            StageOutcome::Passed
        } else {
            StageOutcome::Unrecognized("compile exited 0 but wrote no manifest".into())
        }
    } else if let Some(message) = stderr
        .lines()
        .find_map(|line| line.strip_prefix(SECRECY_PREFIX))
    {
        StageOutcome::Secrecy(message.to_string())
    } else if stderr.starts_with("error[M1001]:") {
        StageOutcome::Unsupported(first_line(&stderr))
    } else {
        match first_error(&stderr) {
            Some(diagnostic) => StageOutcome::Rejected(diagnostic),
            None => StageOutcome::Unrecognized(first_line(&stderr)),
        }
    };
    let _ = fs::remove_dir_all(&dir);
    outcome
}

fn observe_run(path: &str) -> StageOutcome {
    let out = run_cli(&["run", path, "--seed", SEED]);
    if out.status.success() {
        return match String::from_utf8_lossy(&out.stdout).lines().next() {
            Some(header) => StageOutcome::PassedHeader(header.to_string()),
            None => StageOutcome::Unrecognized("run exited 0 with no output".into()),
        };
    }
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    match first_error(&stderr) {
        Some(diagnostic) if diagnostic.0 == "M1001" => StageOutcome::UnsupportedDiag(diagnostic),
        Some(diagnostic) => StageOutcome::Rejected(diagnostic),
        None => StageOutcome::Unrecognized(first_line(&stderr)),
    }
}

fn observe_lang_test(path: &str) -> StageOutcome {
    let out = run_cli(&["lang", "test", path]);
    if out.status.success() {
        return match String::from_utf8_lossy(&out.stdout).lines().last() {
            Some(summary) => StageOutcome::PassedHeader(summary.to_string()),
            None => StageOutcome::Unrecognized("lang test exited 0 with no output".into()),
        };
    }
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    match first_error(&stderr) {
        Some(diagnostic) => StageOutcome::Rejected(diagnostic),
        None => StageOutcome::Unrecognized(first_line(&stderr)),
    }
}

fn observe_protocol(path: &str) -> ProtocolObserved {
    let form = old_text::legacy_form(&repo_root().join(path));
    let path = form.to_str().expect("a path in UTF-8");
    ProtocolObserved {
        check: observe_check(&["check", path, "--json"]),
        compile: observe_compile(path),
        run: observe_run(path),
    }
}

fn observe_lang(path: &str) -> LangObserved {
    LangObserved {
        check: observe_check(&["lang", "check", path, "--json"]),
        test: observe_lang_test(path),
    }
}

fn inventory_mismatches(discovered: &[String], expected: &[&str]) -> Vec<String> {
    let expected_set: BTreeSet<&str> = expected.iter().copied().collect();
    let discovered_set: BTreeSet<&str> = discovered.iter().map(String::as_str).collect();
    let mut mismatches = Vec::new();
    for path in discovered {
        if !expected_set.contains(path.as_str()) {
            mismatches.push(format!("{path}: discovered example has no inventory entry"));
        }
    }
    for path in expected {
        if !discovered_set.contains(path) {
            mismatches.push(format!(
                "{path}: inventory entry has no matching example file"
            ));
        }
    }
    mismatches
}

fn observe_all(discovered: &[String]) -> Vec<(String, Observed)> {
    let workers = std::thread::available_parallelism().map_or(4, |count| count.get().min(4));
    let next = AtomicUsize::new(0);
    let (sender, receiver) = mpsc::channel();
    std::thread::scope(|scope| {
        for _ in 0..workers {
            let sender = sender.clone();
            let next = &next;
            scope.spawn(move || {
                loop {
                    let index = next.fetch_add(1, Ordering::Relaxed);
                    if index >= discovered.len() {
                        break;
                    }
                    let path = &discovered[index];
                    let observed = if path.starts_with("examples/lang/") {
                        Observed::Lang(observe_lang(path))
                    } else {
                        Observed::Protocol(observe_protocol(path))
                    };
                    if sender.send((index, path.clone(), observed)).is_err() {
                        break;
                    }
                }
            });
        }
    });
    drop(sender);
    let mut results: Vec<(usize, String, Observed)> = receiver.iter().collect();
    results.sort_by_key(|(index, _, _)| *index);
    results
        .into_iter()
        .map(|(_, path, observed)| (path, observed))
        .collect()
}

fn fmt_diag(diagnostic: &OwnedDiag) -> String {
    format!("{}@{}:{}", diagnostic.0, diagnostic.1, diagnostic.2)
}

fn fmt_diags(diagnostics: &[OwnedDiag]) -> String {
    diagnostics
        .iter()
        .map(fmt_diag)
        .collect::<Vec<_>>()
        .join(", ")
}

fn owned(diags: &[Diag]) -> Vec<OwnedDiag> {
    diags
        .iter()
        .map(|&(code, line, col)| (code.to_string(), line, col))
        .collect()
}

fn diag_eq(want: Diag, got: &OwnedDiag) -> bool {
    want.0 == got.0 && want.1 == got.1 && want.2 == got.2
}

fn stage_mismatch(path: &str, stage: &str, expected: &str, got: &str) -> String {
    format!("{path} {stage}: expected {expected}, got {got}")
}

fn fmt_stage(outcome: &StageOutcome) -> String {
    match outcome {
        StageOutcome::Passed => "Pass".into(),
        StageOutcome::PassedHeader(header) => format!("Pass ({header})"),
        StageOutcome::Secrecy(message) => format!("Secrecy ({message})"),
        StageOutcome::Unsupported(line) => format!("Unsupported ({line})"),
        StageOutcome::UnsupportedDiag(diagnostic) => {
            format!("Unsupported {}", fmt_diag(diagnostic))
        }
        StageOutcome::Rejected(diagnostic) => format!("Rejected {}", fmt_diag(diagnostic)),
        StageOutcome::Skipped => "Skipped".into(),
        StageOutcome::Unrecognized(why) => format!("Unrecognized ({why})"),
    }
}

fn compare_check(path: &str, expect: &CheckExpect, observed: &CheckObserved) -> Option<String> {
    let (exit, ok, errors, warnings) = match expect {
        CheckExpect::Pass { warnings } => (Some(0), true, Vec::new(), owned(warnings)),
        CheckExpect::Rejected { errors, warnings } => {
            (Some(1), false, owned(errors), owned(warnings))
        }
    };
    match observed {
        CheckObserved::Unrecognized(why) => Some(stage_mismatch(
            path,
            "check",
            &format!(
                "exit={exit:?} ok={ok} errors=[{}] warnings=[{}]",
                fmt_diags(&errors),
                fmt_diags(&warnings)
            ),
            &format!("Unrecognized ({why})"),
        )),
        CheckObserved::Observed(actual) => {
            if actual.exit == exit
                && actual.ok == ok
                && actual.errors == errors
                && actual.warnings == warnings
            {
                None
            } else {
                Some(stage_mismatch(
                    path,
                    "check",
                    &format!(
                        "exit={exit:?} ok={ok} errors=[{}] warnings=[{}]",
                        fmt_diags(&errors),
                        fmt_diags(&warnings)
                    ),
                    &format!(
                        "exit={:?} ok={} errors=[{}] warnings=[{}]",
                        actual.exit,
                        actual.ok,
                        fmt_diags(&actual.errors),
                        fmt_diags(&actual.warnings)
                    ),
                ))
            }
        }
    }
}

fn fmt_compile_expect(expect: &CompileExpect) -> String {
    match expect {
        CompileExpect::Pass => "Pass".into(),
        CompileExpect::Secrecy(message) => format!("Secrecy ({message})"),
        CompileExpect::Unsupported(line) => format!("Unsupported ({line})"),
        CompileExpect::Rejected(diagnostic) => {
            format!(
                "Rejected {}@{}:{}",
                diagnostic.0, diagnostic.1, diagnostic.2
            )
        }
    }
}

fn compare_compile(path: &str, expect: &CompileExpect, observed: &StageOutcome) -> Option<String> {
    let matches = match (expect, observed) {
        (CompileExpect::Pass, StageOutcome::Passed) => true,
        (CompileExpect::Secrecy(want), StageOutcome::Secrecy(got)) => want == got,
        (CompileExpect::Unsupported(want), StageOutcome::Unsupported(got)) => want == got,
        (CompileExpect::Rejected(want), StageOutcome::Rejected(got)) => diag_eq(*want, got),
        _ => false,
    };
    if matches {
        None
    } else {
        Some(stage_mismatch(
            path,
            "compile",
            &fmt_compile_expect(expect),
            &fmt_stage(observed),
        ))
    }
}

fn fmt_run_expect(expect: &RunExpect) -> String {
    match expect {
        RunExpect::Pass { header } => format!("Pass ({header})"),
        RunExpect::Unsupported(diagnostic) => {
            format!(
                "Unsupported {}@{}:{}",
                diagnostic.0, diagnostic.1, diagnostic.2
            )
        }
        RunExpect::Rejected(diagnostic) => {
            format!(
                "Rejected {}@{}:{}",
                diagnostic.0, diagnostic.1, diagnostic.2
            )
        }
    }
}

fn compare_run(path: &str, expect: &RunExpect, observed: &StageOutcome) -> Option<String> {
    let matches = match (expect, observed) {
        (RunExpect::Pass { header }, StageOutcome::PassedHeader(got)) => header == got,
        (RunExpect::Unsupported(want), StageOutcome::UnsupportedDiag(got)) => diag_eq(*want, got),
        (RunExpect::Rejected(want), StageOutcome::Rejected(got)) => diag_eq(*want, got),
        _ => false,
    };
    if matches {
        None
    } else {
        Some(stage_mismatch(
            path,
            "run",
            &fmt_run_expect(expect),
            &fmt_stage(observed),
        ))
    }
}

fn fmt_lang_test_expect(expect: &LangTestExpect) -> String {
    match expect {
        LangTestExpect::Pass { summary } => format!("Pass ({summary})"),
        LangTestExpect::Rejected(diagnostic) => {
            format!(
                "Rejected {}@{}:{}",
                diagnostic.0, diagnostic.1, diagnostic.2
            )
        }
    }
}

fn compare_lang_test(
    path: &str,
    expect: &LangTestExpect,
    observed: &StageOutcome,
) -> Option<String> {
    let matches = match (expect, observed) {
        (LangTestExpect::Pass { summary }, StageOutcome::PassedHeader(got)) => summary == got,
        (LangTestExpect::Rejected(want), StageOutcome::Rejected(got)) => diag_eq(*want, got),
        _ => false,
    };
    if matches {
        None
    } else {
        Some(stage_mismatch(
            path,
            "lang test",
            &fmt_lang_test_expect(expect),
            &fmt_stage(observed),
        ))
    }
}

fn compare_protocol(
    path: &str,
    expect: &ProtocolExpect,
    observed: &ProtocolObserved,
) -> Vec<String> {
    let mut mismatches = Vec::new();
    if let Some(message) = compare_check(path, &expect.check, &observed.check) {
        mismatches.push(message);
    }
    if let Some(message) = compare_compile(path, &expect.compile, &observed.compile) {
        mismatches.push(message);
    }
    if let Some(message) = compare_run(path, &expect.run, &observed.run) {
        mismatches.push(message);
    }
    mismatches
}

fn compare_lang(path: &str, expect: &LangExpect, observed: &LangObserved) -> Vec<String> {
    let mut mismatches = Vec::new();
    if let Some(message) = compare_check(path, &expect.check, &observed.check) {
        mismatches.push(message);
    }
    if let Some(message) = compare_lang_test(path, &expect.test, &observed.test) {
        mismatches.push(message);
    }
    mismatches
}

fn find_protocol(path: &str) -> Option<&'static ProtocolExpect> {
    PROTOCOL_EXPECTED
        .binary_search_by(|entry| entry.path.cmp(path))
        .ok()
        .map(|index| &PROTOCOL_EXPECTED[index])
}

fn find_lang(path: &str) -> Option<&'static LangExpect> {
    LANG_EXPECTED
        .binary_search_by(|entry| entry.path.cmp(path))
        .ok()
        .map(|index| &LANG_EXPECTED[index])
}

#[test]
fn compatibility_baseline() {
    assert!(
        PROTOCOL_EXPECTED
            .windows(2)
            .all(|pair| pair[0].path < pair[1].path),
        "PROTOCOL_EXPECTED must be sorted by path"
    );
    assert!(
        LANG_EXPECTED
            .windows(2)
            .all(|pair| pair[0].path < pair[1].path),
        "LANG_EXPECTED must be sorted by path"
    );
    let discovered = discover(&repo_root());
    let expected_paths: Vec<&str> = PROTOCOL_EXPECTED
        .iter()
        .map(|entry| entry.path)
        .chain(LANG_EXPECTED.iter().map(|entry| entry.path))
        .collect();
    let mut mismatches = inventory_mismatches(&discovered, &expected_paths);
    for (path, observed) in observe_all(&discovered) {
        match (observed, find_protocol(&path), find_lang(&path)) {
            (Observed::Protocol(actual), Some(expect), _) => {
                mismatches.extend(compare_protocol(&path, expect, &actual));
            }
            (Observed::Lang(actual), _, Some(expect)) => {
                mismatches.extend(compare_lang(&path, expect, &actual));
            }
            _ => {}
        }
    }
    assert!(
        mismatches.is_empty(),
        "compatibility baseline: {} mismatch(es)\n{}",
        mismatches.len(),
        mismatches.join("\n")
    );
}

#[test]
fn synthetic_fixtures_match_and_detect_drift() {
    let dir = temp_path("baseline-synthetic", "ws");
    fs::create_dir_all(&dir).unwrap();
    let good = dir.join("good.mb");
    fs::write(
        &good,
        fs::read_to_string(repo_root().join("examples/schnorr.mb")).unwrap(),
    )
    .unwrap();
    let bad = dir.join("bad.mb");
    fs::write(
        &bad,
        fs::read_to_string(repo_root().join("examples/bad_secret_leak.mb")).unwrap(),
    )
    .unwrap();
    let good_path = good.to_string_lossy().into_owned();
    let bad_path = bad.to_string_lossy().into_owned();
    let good_observed = observe_protocol(&good_path);
    let good_expect = ProtocolExpect {
        path: "",
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol Schnorr",
        },
    };
    assert!(
        compare_protocol(&good_path, &good_expect, &good_observed).is_empty(),
        "synthetic good fixture must match its inventory entry"
    );
    let drifted = ProtocolExpect {
        run: RunExpect::Pass {
            header: "protocol Other",
        },
        ..good_expect
    };
    let drift: Vec<String> = compare_protocol(&good_path, &drifted, &good_observed);
    assert_eq!(drift.len(), 1, "{drift:?}");
    assert!(
        drift[0].contains(&good_path) && drift[0].contains(" run: "),
        "{}",
        drift[0]
    );
    let bad_observed = observe_protocol(&bad_path);
    let bad_expect = ProtocolExpect {
        path: "",
        check: CheckExpect::Rejected {
            errors: &[("M0501", 12, 23)],
            warnings: &[],
        },
        compile: CompileExpect::Rejected(("M0501", 12, 23)),
        run: RunExpect::Rejected(("M0501", 12, 23)),
    };
    assert!(
        compare_protocol(&bad_path, &bad_expect, &bad_observed).is_empty(),
        "synthetic bad fixture must match its inventory entry"
    );
    let pass_expect = ProtocolExpect {
        check: CheckExpect::Pass { warnings: &[] },
        compile: CompileExpect::Pass,
        run: RunExpect::Pass {
            header: "protocol Bad",
        },
        ..bad_expect
    };
    assert!(
        !compare_protocol(&bad_path, &pass_expect, &bad_observed).is_empty(),
        "a rejected fixture must not match a passing expectation"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn detects_changed_diagnostic_success_failure_and_skips() {
    let rejected = CheckExpect::Rejected {
        errors: &[("M0501", 12, 23)],
        warnings: &[],
    };
    let shifted = CheckObserved::Observed(CheckOutcome {
        exit: Some(1),
        ok: false,
        errors: vec![("M0501".to_string(), 12, 24)],
        warnings: Vec::new(),
    });
    let message = compare_check("x.mb", &rejected, &shifted).expect("shifted column");
    assert!(
        message.contains("x.mb check:")
            && message.contains("M0501@12:23")
            && message.contains("M0501@12:24"),
        "{message}"
    );
    let passing = CheckObserved::Observed(CheckOutcome {
        exit: Some(0),
        ok: true,
        errors: Vec::new(),
        warnings: Vec::new(),
    });
    assert!(compare_check("x.mb", &CheckExpect::Pass { warnings: &[] }, &shifted).is_some());
    assert!(compare_check("x.mb", &rejected, &passing).is_some());
    assert!(compare_check("x.mb", &CheckExpect::Pass { warnings: &[] }, &passing).is_none());
    assert!(compare_compile("x.mb", &CompileExpect::Pass, &StageOutcome::Skipped).is_some());
    assert!(
        compare_run(
            "x.mb",
            &RunExpect::Pass {
                header: "protocol X"
            },
            &StageOutcome::Skipped
        )
        .is_some()
    );
    assert!(
        compare_lang_test(
            "x.mb",
            &LangTestExpect::Pass { summary: "summary" },
            &StageOutcome::Skipped
        )
        .is_some()
    );
    assert!(
        compare_compile(
            "x.mb",
            &CompileExpect::Pass,
            &StageOutcome::Unrecognized("boom".into())
        )
        .is_some()
    );
    assert!(
        compare_lang_test(
            "x.mb",
            &LangTestExpect::Rejected(("L0001", 1, 1)),
            &StageOutcome::PassedHeader("summary".into())
        )
        .is_some()
    );
}

#[test]
fn detects_missing_and_unclassified_examples() {
    let missing = inventory_mismatches(
        &["examples/a.mb".to_string()],
        &["examples/a.mb", "examples/b.mb"],
    );
    assert_eq!(missing.len(), 1, "{missing:?}");
    assert!(
        missing[0].contains("examples/b.mb") && missing[0].contains("no matching example file"),
        "{}",
        missing[0]
    );
    let extra = inventory_mismatches(
        &["examples/a.mb".to_string(), "examples/c.mb".to_string()],
        &["examples/a.mb"],
    );
    assert_eq!(extra.len(), 1, "{extra:?}");
    assert!(
        extra[0].contains("examples/c.mb") && extra[0].contains("no inventory entry"),
        "{}",
        extra[0]
    );
    assert!(inventory_mismatches(&["examples/a.mb".to_string()], &["examples/a.mb"]).is_empty());
}

#[test]
fn first_error_skips_warnings() {
    let stderr = "warning[M0506]: something\n  --> x.mb:27:22\n   |\n27 | ...\n\
                  error[M0501]: secret `s` cannot be sent without `reveal`\n  --> x.mb:44:33\n";
    assert_eq!(first_error(stderr), Some(("M0501".to_string(), 44, 33)));
    assert_eq!(first_error("error[M1001]: no location follows\n"), None);
    assert_eq!(first_error("error: plain failure\n"), None);
}
