use crate::container::{create_container, unlock_container, unix_now, UnlockOutcome};
use crate::legacy::{
    appdata_flock_dir, estimate_workload_duration_secs, lock_all_unlocked_combined_v3_with_prog,
    register_files_unlocked_batch, register_folder_unlocked_ex, reseal_all_open_combined_with_prog,
    set_harder_encryption_config_enabled, unlock_all_guarded_combined_with_prog,
    ADAPTIVE_BUFFER_SECS, ProgressSnapshot, ProgressTracker,
};
use std::collections::BTreeSet;
use std::fs;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

fn sample_with_cadence<F, R>(prog: &Arc<ProgressTracker>, op: F) -> (R, Vec<ProgressSnapshot>, Duration)
where
    F: FnOnce() -> R,
{
    let done_flag = Arc::new(AtomicBool::new(false));
    let done_bg = done_flag.clone();
    let prog_bg = prog.clone();
    let samples = Arc::new(std::sync::Mutex::new(Vec::<ProgressSnapshot>::with_capacity(256)));
    let samples_bg = samples.clone();

    let sampler = std::thread::spawn(move || {
        while !done_bg.load(Ordering::Relaxed) {
            let s = prog_bg.snapshot();
            if let Ok(mut g) = samples_bg.lock() {
                g.push(s);
            }
            std::thread::sleep(Duration::from_millis(4));
        }
    });

    let t0 = Instant::now();
    let res = op();
    let elapsed = t0.elapsed();
    done_flag.store(true, Ordering::Relaxed);
    let _ = sampler.join();

    let mut out = samples.lock().map(|g| g.clone()).unwrap_or_default();
    out.push(prog.snapshot());
    (res, out, elapsed)
}

fn pct_of(s: ProgressSnapshot) -> Option<u64> {
    if s.work_total == 0 {
        None
    } else {
        Some((s.work_done.saturating_mul(100) / s.work_total).min(100))
    }
}

fn assert_monotonic_and_complete(label: &str, samples: &[ProgressSnapshot]) -> Vec<u64> {
    let mut prev_pct = 0u64;
    let mut distinct_pcts = BTreeSet::new();
    for (idx, s) in samples.iter().enumerate() {
        if let Some(p) = pct_of(*s) {
            assert!(
                p >= prev_pct,
                "{label}: backward progress regression at sample {idx}: {prev_pct}% -> {p}% ({s:?})"
            );
            prev_pct = p;
            distinct_pcts.insert(p);
        }
    }
    let last = *samples.last().expect("at least one sample");
    assert!(last.work_total > 0, "{label}: final work_total must be > 0");
    assert_eq!(
        last.work_done, last.work_total,
        "{label}: final snapshot did not reach 100% ({last:?})"
    );
    if last.files_total > 0 {
        assert_eq!(
            last.files_done, last.files_total,
            "{label}: final files_done != files_total ({last:?})"
        );
    }
    distinct_pcts.into_iter().collect()
}

#[test]
fn progress_tracker_monotonic_prep_to_work_boundary_exhaustive() {
    for prep in [1u64, 2, 5, 12, 15, 20] {
        for real_work in [1u64, 50, 100, 346, 5_000, 100_000, 100_000_000] {
            let p = ProgressTracker::new();
            p.begin_prep(prep, 10);
            let before = pct_of(p.snapshot()).unwrap();
            assert_eq!(before, prep);
            p.commit_work(real_work, 10);
            let after = pct_of(p.snapshot()).unwrap();
            assert!(
                after >= before && after <= before + 1,
                "prep={prep}, real_work={real_work}: before={before}%, after={after}%"
            );
            p.finish();
            assert_eq!(pct_of(p.snapshot()), Some(100));
        }
    }
}

#[test]
fn cadence_mixed_101_files_folder_no_1pct_stall_standard_and_harder_encryption() {
    let _guard = crate::legacy::tests::TEST_APPDATA_GUARD
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let _ = fs::remove_dir_all(appdata_flock_dir());

    let base = std::env::temp_dir().join(format!("flock-cadence-mix101-{}", unix_now()));
    let _ = fs::remove_dir_all(&base);
    let mix_dir = base.join("MixProject");
    let nm_dir = mix_dir.join("node_modules").join("demo_pkg");
    fs::create_dir_all(&nm_dir).unwrap();

    // 100 tiny files + 1 large 24 MiB file (alphabetically last: the classic 1%-halt layout)
    let tiny = vec![0x41u8; 4096];
    for i in 0..100 {
        fs::write(mix_dir.join(format!("a_{i:03}.txt")), &tiny).unwrap();
    }
    let big_len = 24 * 1024 * 1024;
    let big_payload: Vec<u8> = (0..big_len).map(|i| ((i * 29 + 13) & 0xFF) as u8).collect();
    fs::write(mix_dir.join("z_large.bin"), &big_payload).unwrap();
    for i in 0..5 {
        fs::write(nm_dir.join(format!("dep_{i}.js")), b"module.exports = 42;").unwrap();
    }

    let vault = base.join("vault.dat");
    create_container(&vault, b"cad-main", b"cad-decoy", 128 * 1024, 8192).unwrap();
    let UnlockOutcome::Opened(mut sess) = unlock_container(&vault, b"cad-main", 8192, false).unwrap() else {
        panic!("vault open");
    };
    register_folder_unlocked_ex(&mut sess, &mix_dir, true).unwrap();

    // --- Pass A: Harder Encryption ON (FLKV2 full streaming) ---
    set_harder_encryption_config_enabled(true).unwrap();

    let prog_lock = Arc::new(ProgressTracker::new());
    prog_lock.begin_prep(2, 1);
    let (lock_res, lock_samples, lock_dt) = sample_with_cadence(&prog_lock, || {
        reseal_all_open_combined_with_prog(&mut sess, true, Some(&prog_lock))
    });
    assert_eq!(lock_res.unwrap(), (1, 0));
    let lock_pcts = assert_monotonic_and_complete("hard_lock_mix101", &lock_samples);
    let mid_lock: Vec<u64> = lock_pcts.iter().copied().filter(|&p| (15..=85).contains(&p)).collect();
    println!(
        "[TIMING] hard_lock_mix101: {:?}, distinct_pcts={}, mid_count={}",
        lock_dt,
        lock_pcts.len(),
        mid_lock.len()
    );
    assert!(
        lock_pcts.len() >= 5 && !mid_lock.is_empty(),
        "hard_lock_mix101 stalled/jumped instead of smooth cadence: {lock_pcts:?}"
    );
    assert!(!mix_dir.join("z_large.bin").exists());
    drop(sess);

    // HUD-style full Unlock flow (Argon2id KDF prep -> unlock_all_guarded_combined_with_prog)
    let prog_unlock = Arc::new(ProgressTracker::new());
    prog_unlock.begin_prep(3, 1);
    let (unlock_res, unlock_samples, unlock_dt) = sample_with_cadence(&prog_unlock, || {
        let UnlockOutcome::Opened(mut s2) = unlock_container(&vault, b"cad-main", 8192, false).unwrap() else {
            panic!("reopen main");
        };
        prog_unlock.advance_prep(12);
        unlock_all_guarded_combined_with_prog(&mut s2, false, Some(&prog_unlock))
    });
    assert_eq!(unlock_res.unwrap().0, 1);
    let unlock_pcts = assert_monotonic_and_complete("hard_unlock_mix101", &unlock_samples);
    let mid_unlock: Vec<u64> = unlock_pcts.iter().copied().filter(|&p| (20..=85).contains(&p)).collect();
    println!(
        "[TIMING] hard_unlock_mix101: {:?}, distinct_pcts={}, mid_count={}",
        unlock_dt,
        unlock_pcts.len(),
        mid_unlock.len()
    );
    assert!(
        unlock_pcts.len() >= 5 && !mid_unlock.is_empty(),
        "hard_unlock_mix101 stalled/jumped instead of smooth cadence: {unlock_pcts:?}"
    );
    assert_eq!(fs::read(mix_dir.join("z_large.bin")).unwrap(), big_payload);
    assert_eq!(fs::read(mix_dir.join("a_050.txt")).unwrap(), tiny);
    assert!(nm_dir.join("dep_4.js").is_file());

    // --- Pass B: Standard Mode (FLKV5 atomic fast path) ---
    set_harder_encryption_config_enabled(false).unwrap();
    let prog_v5_lock = Arc::new(ProgressTracker::new());
    prog_v5_lock.begin_prep(2, 1);
    let (v5_lres, v5_lsamples, v5_ldt) = sample_with_cadence(&prog_v5_lock, || {
        lock_all_unlocked_combined_v3_with_prog(&vault, Some(&prog_v5_lock))
    });
    assert_eq!(v5_lres.unwrap().0, 1);
    let v5_lpcts = assert_monotonic_and_complete("v5_lock_mix101", &v5_lsamples);
    println!("[TIMING] v5_lock_mix101: {:?}, pcts={:?}", v5_ldt, v5_lpcts);
    assert!(!mix_dir.join("z_large.bin").exists());

    let prog_v5_unlock = Arc::new(ProgressTracker::new());
    prog_v5_unlock.begin_prep(3, 1);
    let (v5_ures, v5_usamples, v5_udt) = sample_with_cadence(&prog_v5_unlock, || {
        let UnlockOutcome::Opened(mut s3) = unlock_container(&vault, b"cad-main", 8192, false).unwrap() else {
            panic!("reopen v5");
        };
        prog_v5_unlock.advance_prep(12);
        unlock_all_guarded_combined_with_prog(&mut s3, false, Some(&prog_v5_unlock))
    });
    assert_eq!(v5_ures.unwrap().0, 1);
    let v5_upcts = assert_monotonic_and_complete("v5_unlock_mix101", &v5_usamples);
    println!("[TIMING] v5_unlock_mix101: {:?}, pcts={:?}", v5_udt, v5_upcts);
    assert_eq!(fs::read(mix_dir.join("z_large.bin")).unwrap(), big_payload);
    assert!(nm_dir.join("dep_0.js").is_file());

    let _ = fs::remove_dir_all(&base);
    let _ = fs::remove_dir_all(appdata_flock_dir());
}

#[test]
fn cadence_standalone_large_file_lock_unlock_no_jump() {
    let _guard = crate::legacy::tests::TEST_APPDATA_GUARD
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let _ = fs::remove_dir_all(appdata_flock_dir());

    let base = std::env::temp_dir().join(format!("flock-cadence-solo-{}", unix_now()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).unwrap();

    let solo = base.join("archive_20mb.bin");
    let data: Vec<u8> = (0..(20 * 1024 * 1024)).map(|i| ((i * 53 + 9) & 0xFF) as u8).collect();
    fs::write(&solo, &data).unwrap();

    let vault = base.join("vault.dat");
    create_container(&vault, b"solo-m", b"solo-d", 128 * 1024, 8192).unwrap();
    let UnlockOutcome::Opened(mut sess) = unlock_container(&vault, b"solo-m", 8192, false).unwrap() else {
        panic!("open");
    };
    register_files_unlocked_batch(&mut sess, &[solo.clone()]).unwrap();

    let prog_l = Arc::new(ProgressTracker::new());
    prog_l.begin_prep(2, 1);
    let (lres, lsamples, ldt) = sample_with_cadence(&prog_l, || {
        reseal_all_open_combined_with_prog(&mut sess, true, Some(&prog_l))
    });
    assert_eq!(lres.unwrap(), (0, 1));
    let lpcts = assert_monotonic_and_complete("solo_20mb_lock", &lsamples);
    let lmid: Vec<u64> = lpcts.iter().copied().filter(|&p| (15..=85).contains(&p)).collect();
    println!("[TIMING] solo_20mb_lock: {:?}, pcts={:?}", ldt, lpcts);
    assert!(lpcts.len() >= 5 && !lmid.is_empty(), "solo lock jumped: {lpcts:?}");
    assert!(!solo.exists());

    let prog_u = Arc::new(ProgressTracker::new());
    prog_u.begin_prep(3, 1);
    let (ures, usamples, udt) = sample_with_cadence(&prog_u, || {
        prog_u.advance_prep(12);
        unlock_all_guarded_combined_with_prog(&mut sess, true, Some(&prog_u))
    });
    assert_eq!(ures.unwrap().2, 1);
    let upcts = assert_monotonic_and_complete("solo_20mb_unlock", &usamples);
    let umid: Vec<u64> = upcts.iter().copied().filter(|&p| (20..=85).contains(&p)).collect();
    println!("[TIMING] solo_20mb_unlock: {:?}, pcts={:?}", udt, upcts);
    assert!(upcts.len() >= 5 && !umid.is_empty(), "solo unlock jumped: {upcts:?}");
    assert_eq!(fs::read(&solo).unwrap(), data);

    let _ = fs::remove_dir_all(&base);
    let _ = fs::remove_dir_all(appdata_flock_dir());
}

#[test]
fn cadence_v5_plus_heavy_standalone_mixed_workload() {
    let _guard = crate::legacy::tests::TEST_APPDATA_GUARD
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let _ = fs::remove_dir_all(appdata_flock_dir());
    let _ = set_harder_encryption_config_enabled(false);

    let base = std::env::temp_dir().join(format!("flock-cadence-v5mix-{}", unix_now()));
    let _ = fs::remove_dir_all(&base);
    let v5_dir = base.join("ManySmall460");
    fs::create_dir_all(&v5_dir).unwrap();
    for i in 0..460 {
        fs::write(v5_dir.join(format!("f_{i:03}.txt")), b"tiny-v5-entry").unwrap();
    }
    let solo = base.join("heavy_24mb.bin");
    let big: Vec<u8> = (0..(24 * 1024 * 1024)).map(|i| ((i * 17 + 3) & 0xFF) as u8).collect();
    fs::write(&solo, &big).unwrap();

    let vault = base.join("vault.dat");
    create_container(&vault, b"v5m-m", b"v5m-d", 128 * 1024, 8192).unwrap();
    let UnlockOutcome::Opened(mut sess) = unlock_container(&vault, b"v5m-m", 8192, false).unwrap() else {
        panic!("open");
    };
    register_folder_unlocked_ex(&mut sess, &v5_dir, true).unwrap();
    register_files_unlocked_batch(&mut sess, &[solo.clone()]).unwrap();
    drop(sess);

    // Lock: V5 folder (460 files, fast) + 24 MiB standalone file (heavy stream)
    let prog_l = Arc::new(ProgressTracker::new());
    prog_l.begin_prep(2, 461);
    let (lres, lsamples, ldt) = sample_with_cadence(&prog_l, || {
        lock_all_unlocked_combined_v3_with_prog(&vault, Some(&prog_l))
    });
    assert_eq!(lres.unwrap().0, 1);
    let lpcts = assert_monotonic_and_complete("v5_plus_heavy_lock", &lsamples);
    let mid_l: Vec<u64> = lpcts.iter().copied().filter(|&p| (25..=85).contains(&p)).collect();
    println!("[TIMING] v5_plus_heavy_lock: {:?}, pcts={:?}", ldt, lpcts);
    assert!(
        !mid_l.is_empty(),
        "V5 finished prematurely skewed bar near 99%: {lpcts:?}"
    );
    assert!(!v5_dir.join("f_000.txt").exists() && !solo.exists());

    // Unlock: both V5 + 24 MiB standalone file
    let prog_u = Arc::new(ProgressTracker::new());
    prog_u.begin_prep(3, 461);
    let (ures, usamples, udt) = sample_with_cadence(&prog_u, || {
        let UnlockOutcome::Opened(mut s2) = unlock_container(&vault, b"v5m-m", 8192, false).unwrap() else {
            panic!("reopen");
        };
        prog_u.advance_prep(12);
        unlock_all_guarded_combined_with_prog(&mut s2, false, Some(&prog_u))
    });
    let u = ures.unwrap();
    assert_eq!((u.0, u.2), (1, 1));
    let upcts = assert_monotonic_and_complete("v5_plus_heavy_unlock", &usamples);
    let mid_u: Vec<u64> = upcts.iter().copied().filter(|&p| (25..=85).contains(&p)).collect();
    println!("[TIMING] v5_plus_heavy_unlock: {:?}, pcts={:?}", udt, upcts);
    assert!(
        !mid_u.is_empty(),
        "V5+heavy unlock skewed prematurely near 99%: {upcts:?}"
    );
    assert_eq!(fs::read(&solo).unwrap(), big);
    assert_eq!(fs::read(v5_dir.join("f_459.txt")).unwrap(), b"tiny-v5-entry");

    let _ = fs::remove_dir_all(&base);
    let _ = fs::remove_dir_all(appdata_flock_dir());
}

#[test]
fn progress_tracker_reserves_and_releases_persist_tail_cleanly() {
    let p = ProgressTracker::new();
    p.begin_prep(4, 1);
    p.enable_persist_tail();
    p.commit_work(10_000, 1);
    // Saturate streaming/wipe units: tracker MUST stay strictly below 100% until release_persist_tail()
    p.add_work(100_000);
    let pre_save = pct_of(p.snapshot()).unwrap();
    assert!(
        (90..=96).contains(&pre_save),
        "expected progress to hold ~94-95% while waiting for save_container(), got {pre_save}%"
    );
    p.release_persist_tail();
    assert_eq!(pct_of(p.snapshot()), Some(100));
    p.finish();
    let fin = p.snapshot();
    assert_eq!(fin.work_done, fin.work_total);
}

#[test]
fn cadence_parallel_two_heavy_streams_plus_persist_tail_roundtrip() {
    let _guard = crate::legacy::tests::TEST_APPDATA_GUARD
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let _ = fs::remove_dir_all(appdata_flock_dir());

    let base = std::env::temp_dir().join(format!("flock-cadence-2heavy-{}", unix_now()));
    let _ = fs::remove_dir_all(&base);
    let dir_a = base.join("HeavyA");
    let dir_b = base.join("HeavyB");
    fs::create_dir_all(&dir_a).unwrap();
    fs::create_dir_all(&dir_b).unwrap();

    for i in 0..32 {
        fs::write(dir_a.join(format!("s_{i:02}.txt")), b"alpha-small-entry").unwrap();
        fs::write(dir_b.join(format!("s_{i:02}.txt")), b"beta-small-entry").unwrap();
    }
    let big_a: Vec<u8> = (0..(20 * 1024 * 1024)).map(|i| ((i * 31 + 7) & 0xFF) as u8).collect();
    let big_b: Vec<u8> = (0..(18 * 1024 * 1024)).map(|i| ((i * 43 + 11) & 0xFF) as u8).collect();
    fs::write(dir_a.join("payload_a.bin"), &big_a).unwrap();
    fs::write(dir_b.join("payload_b.bin"), &big_b).unwrap();

    let vault = base.join("vault.dat");
    create_container(&vault, b"2h-m", b"2h-d", 128 * 1024, 8192).unwrap();
    let UnlockOutcome::Opened(mut sess) = unlock_container(&vault, b"2h-m", 8192, false).unwrap() else {
        panic!("open");
    };
    register_folder_unlocked_ex(&mut sess, &dir_a, true).unwrap();
    register_folder_unlocked_ex(&mut sess, &dir_b, true).unwrap();

    set_harder_encryption_config_enabled(true).unwrap();

    let prog_l = Arc::new(ProgressTracker::new());
    prog_l.begin_prep(2, 66);
    let (lres, lsamples, ldt) = sample_with_cadence(&prog_l, || {
        reseal_all_open_combined_with_prog(&mut sess, true, Some(&prog_l))
    });
    assert_eq!(lres.unwrap(), (2, 0));
    let lpcts = assert_monotonic_and_complete("two_heavy_hard_lock", &lsamples);
    let lmid: Vec<u64> = lpcts.iter().copied().filter(|&p| (15..=88).contains(&p)).collect();
    println!("[TIMING] two_heavy_hard_lock: {:?}, distinct_pcts={}, mid={}", ldt, lpcts.len(), lmid.len());
    assert!(lpcts.len() >= 8 && lmid.len() >= 5, "two-heavy lock stalled: {lpcts:?}");
    assert!(!dir_a.join("payload_a.bin").exists() && !dir_b.join("payload_b.bin").exists());

    let prog_u = Arc::new(ProgressTracker::new());
    prog_u.begin_prep(3, 66);
    let (ures, usamples, udt) = sample_with_cadence(&prog_u, || {
        prog_u.advance_prep(12);
        unlock_all_guarded_combined_with_prog(&mut sess, true, Some(&prog_u))
    });
    let u = ures.unwrap();
    assert_eq!(u.0, 2);
    let upcts = assert_monotonic_and_complete("two_heavy_hard_unlock", &usamples);
    let umid: Vec<u64> = upcts.iter().copied().filter(|&p| (20..=88).contains(&p)).collect();
    println!("[TIMING] two_heavy_hard_unlock: {:?}, distinct_pcts={}, mid={}", udt, upcts.len(), umid.len());
    assert!(upcts.len() >= 8 && umid.len() >= 5, "two-heavy unlock stalled: {upcts:?}");
    assert_eq!(fs::read(dir_a.join("payload_a.bin")).unwrap(), big_a);
    assert_eq!(fs::read(dir_b.join("payload_b.bin")).unwrap(), big_b);
    assert_eq!(fs::read(dir_a.join("s_17.txt")).unwrap(), b"alpha-small-entry");
    assert_eq!(fs::read(dir_b.join("s_29.txt")).unwrap(), b"beta-small-entry");

    let _ = fs::remove_dir_all(&base);
    let _ = fs::remove_dir_all(appdata_flock_dir());
    let _ = set_harder_encryption_config_enabled(false);
}

#[test]
fn flkv6_multi_lane_hard_mode_hybrid_cache_and_v3_passwordless_roundtrip() {
    let _guard = crate::legacy::tests::TEST_APPDATA_GUARD
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let _ = fs::remove_dir_all(appdata_flock_dir());

    let base = std::env::temp_dir().join(format!("flock-v6-suite-{}", unix_now()));
    let _ = fs::remove_dir_all(&base);
    let folder = base.join("WorkTree");
    let sub_deep = folder.join("src").join("nested").join("deep");
    let nm_pkg = folder.join("node_modules").join("dep-pkg");
    fs::create_dir_all(&sub_deep).unwrap();
    fs::create_dir_all(&nm_pkg).unwrap();

    // Mixed file sizes: 0B empty + 140 nested small + 6x3MiB shard chunks + 17MiB big.s + node_modules cache
    fs::write(sub_deep.join("empty.txt"), b"").unwrap();
    for i in 0..140 {
        let p = sub_deep.join(format!("item_{i:03}.dat"));
        let body: Vec<u8> = (0..(16 * 1024 + i * 37)).map(|j| ((j + i) & 0xFF) as u8).collect();
        fs::write(p, body).unwrap();
    }
    let mid_blob: Vec<u8> = (0..(3 * 1024 * 1024 + 123)).map(|i| ((i * 19 + 3) & 0xFF) as u8).collect();
    for k in 0..6 {
        fs::write(folder.join(format!("mid_{k}.bin")), &mid_blob).unwrap();
    }
    let big_blob: Vec<u8> = (0..(17 * 1024 * 1024 + 77)).map(|i| ((i * 53 + 9) & 0xFF) as u8).collect();
    fs::write(folder.join("movie_big.bin"), &big_blob).unwrap();
    for j in 0..8 {
        fs::write(nm_pkg.join(format!("mod_{j}.js")), format!("exports.id={j};")).unwrap();
    }

    let vault = base.join("vault.dat");
    create_container(&vault, b"v6-master", b"v6-decoy", 128 * 1024, 8192).unwrap();
    let UnlockOutcome::Opened(mut sess) = unlock_container(&vault, b"v6-master", 8192, false).unwrap() else {
        panic!("expected master container open");
    };
    register_folder_unlocked_ex(&mut sess, &folder, true).unwrap();
    set_harder_encryption_config_enabled(true).unwrap();

    // 1. Multi-lane FLKV6 lock in Harder Encryption mode
    let prog_l = Arc::new(ProgressTracker::new());
    prog_l.begin_prep(2, 148);
    let (lres, lsamples, ldt) = sample_with_cadence(&prog_l, || {
        reseal_all_open_combined_with_prog(&mut sess, true, Some(&prog_l))
    });
    assert_eq!(lres.unwrap(), (1, 0));
    let lpcts = assert_monotonic_and_complete("v6_hard_lock", &lsamples);
    let lmid: Vec<u64> = lpcts.iter().copied().filter(|&p| (12..=88).contains(&p)).collect();
    println!("[TIMING] v6_hard_lock_148: {:?}, pcts={:?}", ldt, lpcts);
    assert!(lpcts.len() >= 6 && lmid.len() >= 3, "v6 lock stalled: {lpcts:?}");
    for w in lpcts.windows(2) {
        assert!(w[1] - w[0] <= 45, "v6 lock had progress cliff: {lpcts:?}");
    }

    assert!(!folder.join("movie_big.bin").exists());
    assert!(!folder.join("node_modules").exists());
    let blob_p = std::path::PathBuf::from(&sess.sealed_folders[0].blob_path);
    let blob_hdr = fs::read(&blob_p).unwrap();
    assert!(blob_hdr.len() > 5 && &blob_hdr[..5] == b"FLKV6", "expected FLKV6 header");

    // 2. Wrong password + decoy isolation must not open or leak real FLKV6 folder
    assert!(matches!(unlock_container(&vault, b"wrong-pass", 8192, false).unwrap(), UnlockOutcome::Denied));
    let UnlockOutcome::Opened(decoy_sess) = unlock_container(&vault, b"v6-decoy", 8192, false).unwrap() else {
        panic!("expected decoy open");
    };
    assert!(decoy_sess.sealed_folders.is_empty(), "decoy view must stay isolated from real FLKV6 folders");
    drop(decoy_sess);

    // 3. Multi-lane FLKV6 unlock + hybrid cache restore + smooth cadence
    let prog_u = Arc::new(ProgressTracker::new());
    prog_u.begin_prep(3, 148);
    let (ures, usamples, udt) = sample_with_cadence(&prog_u, || {
        prog_u.advance_prep(10);
        unlock_all_guarded_combined_with_prog(&mut sess, true, Some(&prog_u))
    });
    assert_eq!(ures.unwrap().0, 1);
    let upcts = assert_monotonic_and_complete("v6_hard_unlock", &usamples);
    let umid: Vec<u64> = upcts.iter().copied().filter(|&p| (12..=88).contains(&p)).collect();
    println!("[TIMING] v6_hard_unlock_148: {:?}, pcts={:?}", udt, upcts);
    assert!(upcts.len() >= 6 && umid.len() >= 3, "v6 unlock stalled: {upcts:?}");
    for w in upcts.windows(2) {
        assert!(w[1] - w[0] <= 45, "v6 unlock had progress cliff: {upcts:?}");
    }

    assert_eq!(fs::read(sub_deep.join("empty.txt")).unwrap(), b"");
    let expected_i19: Vec<u8> = (0..(16 * 1024 + 19 * 37)).map(|j| ((j + 19) & 0xFF) as u8).collect();
    assert_eq!(fs::read(sub_deep.join("item_019.dat")).unwrap(), expected_i19);
    let expected_i137: Vec<u8> = (0..(16 * 1024 + 137 * 37)).map(|j| ((j + 137) & 0xFF) as u8).collect();
    assert_eq!(fs::read(sub_deep.join("item_137.dat")).unwrap(), expected_i137);
    assert_eq!(fs::read(folder.join("mid_5.bin")).unwrap(), mid_blob);
    assert_eq!(fs::read(folder.join("movie_big.bin")).unwrap(), big_blob);
    assert_eq!(fs::read(nm_pkg.join("mod_5.js")).unwrap(), b"exports.id=5;");

    // 4. Passwordless X25519 V3 lock + reopen & unseal roundtrip
    let prog_pw = Arc::new(ProgressTracker::new());
    prog_pw.begin_prep(2, 148);
    let (pw_res, pw_samples, pw_dt) = sample_with_cadence(&prog_pw, || {
        lock_all_unlocked_combined_v3_with_prog(&vault, Some(&prog_pw))
    });
    assert_eq!(pw_res.unwrap().0, 1);
    let pw_pcts = assert_monotonic_and_complete("v6_passwordless_v3_lock", &pw_samples);
    println!("[TIMING] v6_v3_pwless_lock_148: {:?}, pcts={:?}", pw_dt, pw_pcts);
    assert!(!folder.join("movie_big.bin").exists());
    let blob_v3_hdr = fs::read(&blob_p).unwrap();
    assert!(blob_v3_hdr.len() > 97 && &blob_v3_hdr[92..97] == b"FLKV6", "expected V3-wrapped FLKV6 header");

    let UnlockOutcome::Opened(mut sess2) = unlock_container(&vault, b"v6-master", 8192, false).unwrap() else {
        panic!("expected reopen");
    };
    let prog_u2 = Arc::new(ProgressTracker::new());
    prog_u2.begin_prep(3, 148);
    let (u2_res, _, _) = sample_with_cadence(&prog_u2, || {
        unlock_all_guarded_combined_with_prog(&mut sess2, true, Some(&prog_u2))
    });
    assert_eq!(u2_res.unwrap().0, 1);
    assert_eq!(fs::read(folder.join("movie_big.bin")).unwrap(), big_blob);
    assert_eq!(fs::read(nm_pkg.join("mod_7.js")).unwrap(), b"exports.id=7;");

    let _ = set_harder_encryption_config_enabled(false);
    let _ = fs::remove_dir_all(&base);
    let _ = fs::remove_dir_all(appdata_flock_dir());
}

#[test]
fn adaptive_workload_estimator_and_live_buffer_creep_invariants() {
    let v5_est = estimate_workload_duration_secs(2 * 1024 * 1024 * 1024, 5_000, false, false);
    let hard_big = estimate_workload_duration_secs(2 * 1024 * 1024 * 1024, 5_000, true, false);
    let hard_small = estimate_workload_duration_secs(10 * 1024 * 1024, 50, true, false);
    let with_kdf = estimate_workload_duration_secs(10 * 1024 * 1024, 50, true, true);
    assert!(v5_est < 1.0, "standard FLKV5 estimate should stay sub-second: {v5_est}");
    assert!(hard_big > hard_small * 5.0, "larger workload must scale ETA: big={hard_big}, small={hard_small}");
    assert!(with_kdf > hard_small, "KDF overhead must increase initial estimate");

    let p = ProgressTracker::new();
    p.begin_prep_smart(3, 400, 128 * 1024 * 1024, true, true);
    let t0 = Instant::now();
    let s0 = p.live_status_at(t0);
    let s1 = p.live_status_at(t0 + Duration::from_millis(350));
    let s2 = p.live_status_at(t0 + Duration::from_millis(850));
    assert!(s1.frac > s0.frac, "KDF phase must creep smoothly instead of freezing at 3%: {s0:?} -> {s1:?}");
    assert!(s2.frac > s1.frac && s2.frac <= 0.20, "KDF creep must stay bounded before commit: {s2:?}");
    assert!((s2.est_total_secs - (estimate_workload_duration_secs(128 * 1024 * 1024, 400, true, true) + ADAPTIVE_BUFFER_SECS)).abs() < 0.01);

    // Seed updated byte/file workload + transition into real work without any backward step
    p.seed_workload(256 * 1024 * 1024, 420, true);
    p.enable_persist_tail();
    p.commit_work(10_000, 420);
    let sc = p.live_status_at(t0 + Duration::from_millis(900));
    assert!(sc.frac >= s2.frac, "commit_work must preserve monotonicity: s2={s2:?}, sc={sc:?}");

    // Simulate active progress + brief Defender/container-save pause
    p.add_work(8_000);
    let sa = p.live_status();
    let sb = p.live_status_at(Instant::now() + Duration::from_millis(600));
    assert!(sa.frac >= sc.frac && sb.frac > sa.frac, "buffer drift should gently keep moving during IO/save pauses");
    assert!(sb.frac <= 0.985 && !sb.finished, "never report 100% before finish()");
    assert!(sb.frac - sa.frac <= 0.06, "bounded creep headroom prevents fake jumps: {sa:?} -> {sb:?}");

    p.release_persist_tail();
    p.finish();
    let fin = p.live_status();
    assert_eq!(fin.pct, 100);
    assert_eq!(fin.frac, 1.0);
    assert!(fin.finished);

    p.reset();
    let cleared = p.snapshot();
    assert_eq!(
        (cleared.work_done, cleared.work_total, cleared.files_done, cleared.files_total),
        (0, 0, 0, 0)
    );
}
