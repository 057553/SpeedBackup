"""Verify the native feature gates and packaged device capability checks."""
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]

if __name__ == '__main__':
    tools = (ROOT/'rust/src/runtime/controller.rs').read_text(encoding='utf-8')
    # The device validates capabilities and runs fixtures. Check telemetry
    # against the responsible module here, independent of ELF layout.
    migrated = {
        'runtime/controller.rs': ('fn navigate(', 'fn dispatch(', 'fn cleanup(', 'fn stale(', 'fn verify_restore(', 'fn approved('),
        'tasks/backup.rs': ('SB_WORKER_PLAN','Worker::start(', 'worker_progress_binding_is_per_archive', 'metadata_index::checkpoint(j,destination.missing)'),
        'guard/guard_orchestrator.rs': ('struct BackupGuard', 'impl Drop for BackupGuard', 'APP_LOCAL_READ_RELEASE_DONE', 'fn corrective(', 'CGROUP_WCHAN_CORRECTIVE_BEGIN'),
        'tasks/pack.rs': ('guard.owns(pkg)', 'tty_session::flush_archive()','APP_LOCAL_READ_RELEASE_ARM','owner.finish(true)','diagnostics::failure(j,&self,journal', 'archive_receipts::'),
        'storage/metadata_index.rs': ('prescan::metadata_state(j,pkgs)', 'REMOTE_APPDETAILS_BUNDLE_ALLOW_SHRINK',
                              'j.tmp.join(".appdetails_expected")', 'publication_bin(&j.protocol'),
        'runtime/session_startup.rs': ('env("_ROOT_DAEMON_READY")=="1"', 'm.file_type().is_socket()'),
        'storage/prescan_ops.rs': ('APPSTATE_ROOT_PROTOCOL_TIMING', 'speedbackup.appstate_root_protocol_timing.v1',
                           'appstate_run::verified_features(j)', 'requestBodyBytes=', 'SPEEDSCAN_DIRSIZE_HINTS_FILE=',
                           'DIRSIZE_MAP_STATS_SINGLEPASS', 'REMOTE_FIRST_FULL_PRESIZE_PLAN_OK',
                           'rust-local-firstfull-bundle-v1', 'REMOTE_FIRST_FULL_PRESIZE_FACTS_REUSE_DISABLED'),
        'storage/payload_report.rs': ('perEntryForks=0', 'BACKUP_PRESCAN_EXACT_INPUT_READY'),
        'runtime/command_lifecycle.rs': ('NATIVE_BOUNDED_BEGIN', 'facts_command('),
        'tasks/pack_diagnostics.rs': ('_TIMEOUT_MS', 'command_lifecycle::facts_command('),
    }
    for module, markers in migrated.items():
        body = (ROOT/'rust/src'/module).read_text(encoding='utf-8')
        for marker in markers:
            def compact(code):
                return re.sub(r',(?=[)\]])', '', re.sub(r'\s+', '', code))
            if marker not in body and compact(marker) not in compact(body):
                raise ValueError(f'Missing native selftest predicate in {module} {marker!r}')
    print(f'Native selftest predicates checked in {len(migrated)} modules')
    rust = (ROOT/'rust/src/bin/speedscan.rs').read_text(encoding='utf-8')
    branch = re.search(r'^(?P<indent>[ \t]*)(?:Some\("--capabilities"\) \| )?Some\("capabilities"\) => \{(?P<body>.*?)^\1\}', rust, re.M | re.S)
    declaration = re.search(r'const SPEEDSCAN_CAPABILITIES\s*:\s*&str\s*=\s*concat!\((.*?)\);', rust, re.S)
    if not branch or not declaration or 'print!("{SPEEDSCAN_CAPABILITIES}")' not in branch.group("body"):
        raise ValueError('Missing speedscan capability declaration branch')
    declared = set(re.findall(r'speedscan\.[a-zA-Z0-9_.]+', declaration.group(1)))
    # Minimum device contract retained independently of runtime discovery.
    required = {
        'speedscan.app_media_index.v1',
        'speedscan.appdetails_bundle_audit.v1',
        'speedscan.appdetails_bundle_audit_scoped_cover.v1',
        'speedscan.appdetails_bundle_audit_seed_expansion.v1',
        'speedscan.appdetails_bundle_audit_seedless_stage_cover.v1',
        'speedscan.appdetails_bundle_audit_seedless_taint.v1',
        'speedscan.appdetails_bundle_manifest.v1',
        'speedscan.appdetails_health_batch.v1',
        'speedscan.appdetails_seed_index.v1',
        'speedscan.appdetails_seed_index_strict_meta.v1',
        'speedscan.appdetails_summary_map.v1',
        'speedscan.appstate_match_canonical_v2.v1',
        'speedscan.appstate_match_canonical_v3.v1',
        'speedscan.appstate_match_canonical_v4.v1',
        'speedscan.appstate_match_map.v1',
        'speedscan.argv_non_utf8_clean_fail.v1',
        'speedscan.backup_entry_presence_map.v1',
        'speedscan.backup_plan_coverage.v1',
        'speedscan.backup_prescan_exact_input_batch.v1',
        'speedscan.backup_prescan_plan.v1',
        'speedscan.backup_run_model.v1',
        'speedscan.changed_apps_plan.v1',
        'speedscan.changed_entry_facts.v1',
        'speedscan.debug_consolidate.v1',
        'speedscan.dir_size_manifest.v1',
        'speedscan.dir_size_map_hint_schedule.v1',
        'speedscan.dir_size_map_nested_singlepass.v1',
        'speedscan.dir_size_map_profiler.v1',
        'speedscan.dir_size_map_route_trie.v1',
        'speedscan.dir_size_map_v2.v1',
        'speedscan.dir_size_map_workers24_cap.v1',
        'speedscan.dir_size_map_workers8_cap.v1',
        'speedscan.dir_size_tar_input_map.v1',
        'speedscan.dir_size_worker_scanroots.v1',
        'speedscan.entry_size_facts.v1',
        'speedscan.full_convergence_stage3.v1',
        'speedscan.full_convergence_stage4.v1',
        'speedscan.full_convergence_stage5.v1',
        'speedscan.json_ops.v1',
        'speedscan.local_fastskip_join.v1',
        'speedscan.local_fastskip_join_stats_v2.v1',
        'speedscan.local_fastskip_presize_bundle_v1.v1',
        'speedscan.local_fastskip_presize_plan_v3.v1',
        'speedscan.local_fastskip_presize_plan_v4.v1',
        'speedscan.manifest_diff_cache_index.v1',
        'speedscan.manifest_diff_cache_index.v2',
        'speedscan.owned_bounded_run.v1',
        'speedscan.payload_archive_set.v1',
        'speedscan.payload_stats.v1',
        'speedscan.remaining_batch.v1',
        'speedscan.remote_fastskip_presize_bundle_v1.v1',
        'speedscan.remote_manifest_plan.v1',
        'speedscan.remote_maps.v1',
        'speedscan.remote_orphan_candidates.v1',
        'speedscan.remote_orphan_plan.v1',
        'speedscan.remote_stream_local_read_final_plan.v1',
        'speedscan.remote_stream_local_read_plan.v1',
        'speedscan.remote_stream_local_read_plan.v2',
        'speedscan.restore_package_maps.v1',
        'speedscan.restore_payload_plan.v1',
        'speedscan.restore_payload_plan_full.v1',
        'speedscan.restore_source_verify.v1',
        'speedscan.restore_summary.v1',
        'speedscan.restore_tree_audit_bytes.v1',
        'speedscan.restore_tree_manifest_bytes.v1',
        'speedscan.restore_tree_verify.v1',
        'speedscan.result_contract.v1',
        'speedscan.selected_apps_map.v1',
        'speedscan.stream_entry_perf_child_elapsed.v1',
        'speedscan.stream_entry_perf_resolver.v1',
        'speedscan.stream_entry_post_body_semantics.v1',
        'speedscan.tar_input_hardlink_type_safe.v1',
        'speedscan.tar_source_manifest.v1',
        'speedscan.tree_pack_plan.v1',
        'speedscan.tsv_decimal_sum.v1',
    }
    runtime = re.search(r'^const REQUIRED_SCAN:\s*&str\s*=\s*"([^"]+)"', tools, re.M)
    if not required or not runtime:
        raise ValueError('Missing selftest/runtime capability requirements')
    missing = (required | set(runtime.group(1).split())) - declared
    if missing:
        raise ValueError(f'Stale speedscan capability requirements: {sorted(missing)}')
    print(f'Speedscan selftest: {len(required)} required capabilities match Rust declarations')
