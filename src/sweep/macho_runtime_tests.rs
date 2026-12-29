//! A reader change must not replace a historical plan or mix its rows
//! with newly interpreted metadata on resume.

use super::*;
use crate::store::{self, InputPolicy};

#[test]
fn macho_runtime_plans_remain_distinct_when_detached() -> Result<()> {
    let limits = DiscoveryLimits::default();
    for (runtime, protected) in [(true, false), (false, true), (true, true), (false, false)] {
        let changed = runtime || protected;
        let scratch = crate::strings::fixtures::Scratch::new("macho-runtime-plans");
        let root = scratch.0.join("store");
        let path = scratch.0.join("fixture.bin");
        fs::write(&path, store::runtime_fixture(43, runtime, protected))?;
        let id = store::hash_file(&path)?;
        // Resolver-backed discovery without a stored input writes the
        // same base key and limits as a historical unmarked plan.
        let before = prepare_sweep_with_verified_source(&root, &id, limits, &path, || {
            Ok(ImageSource::Native(path.clone()))
        })?;
        let old = &before.sweep_id;
        assert_eq!(plan_input_policy(&root, &id, old), InputPolicy::Original);
        let snapshot = store::snapshot_input(&path, &root, u64::MAX)?;
        assert_eq!(
            crate::catalog::best_native_sweep(&root, &id)?.is_none(),
            changed
        );
        let now = prepare_sweep(&root, &id, limits)?;
        assert_eq!(&now.sweep_id != old, changed);
        assert_eq!(
            plan_input_policy(&root, &id, &now.sweep_id) == InputPolicy::MachoRuntime,
            changed
        );
        assert!(now.candidate_count > 0, "{now:?}");
        if changed {
            let error = run_sweep_slice(&root, &id, old, 8).unwrap_err();
            assert!(format!("{error:#}").contains("read-only"), "{error:#}");
        }
        let done = run_sweep_slice(&root, &id, &now.sweep_id, 8)?;
        assert_eq!(done.pending, 0);
        assert_eq!(done.failed, 0);
        assert_eq!(
            sweep_progress(&root, &id, old)?.candidate_count,
            before.candidate_count
        );
        let selected = || crate::catalog::best_native_sweep(&root, &id);
        assert_eq!(selected()?.as_ref(), Some(&now.sweep_id));
        let aside = scratch.0.join("aside");
        fs::rename(&snapshot.path, &aside)?;
        store::forget_input_policy(&id);
        assert_eq!(store::known_input_policy(&root, &id), None);
        assert_eq!(selected()?.as_ref(), Some(&now.sweep_id));
        assert_eq!(prepare_sweep(&root, &id, limits)?.sweep_id, now.sweep_id);
        fs::rename(aside, &snapshot.path)?;
        assert_eq!(prepare_sweep(&root, &id, limits)?.sweep_id, now.sweep_id);
    }
    Ok(())
}

#[test]
fn a_repaired_snapshot_preserves_the_verified_native_plan() -> Result<()> {
    let limits = DiscoveryLimits::default();
    for (tag, runtime) in [(0x61e0, true), (0x61e1, false)] {
        let scratch = crate::strings::fixtures::Scratch::new("macho-runtime-repair");
        let root = scratch.0.join("store");
        let input = scratch.0.join("fixture.bin");
        fs::write(&input, store::runtime_fixture(tag, runtime, false))?;
        let snapshot = store::snapshot_input(&input, &root, u64::MAX)?;
        let id = &snapshot.binary_id;
        let expected = if runtime {
            InputPolicy::MachoRuntime
        } else {
            InputPolicy::Original
        };
        let before = prepare_sweep(&root, id, limits)?;
        assert_eq!(plan_input_policy(&root, id, &before.sweep_id), expected);
        let held = scratch.0.join("intact");
        fs::rename(&snapshot.path, &held)?;
        // Keep the size and a readable Mach-O header but switch the facts the
        // policy cares about. A failed verification is unknown and retryable.
        fs::write(&snapshot.path, store::runtime_fixture(tag, !runtime, false))?;
        assert_eq!(fs::metadata(&snapshot.path)?.len(), snapshot.size);
        store::forget_input_policy(id);
        assert!(store::open_snapshot(&root, id).is_err());
        assert_eq!(store::known_input_policy(&root, id), None);
        let alternate = snapshot.path.with_file_name("input-child-1.bin");
        fs::rename(&held, &alternate)?;
        assert_eq!(store::open_snapshot(&root, id)?, alternate);
        assert_eq!(store::known_input_policy(&root, id), Some(expected));
        store::forget_input_policy(id);
        assert_eq!(prepare_sweep(&root, id, limits)?.sweep_id, before.sweep_id);
        assert_eq!(
            crate::catalog::best_native_sweep(&root, id)?,
            Some(before.sweep_id.clone())
        );
        let done = run_sweep_slice(&root, id, &before.sweep_id, 8)?;
        assert_eq!((done.pending, done.failed), (0, 0));
    }
    Ok(())
}
