"""Verify inputs and calculate alert histories for the fixed replay."""
from experiments.check_products import point_groups
from experiments.decision_chain_inputs import (
    LAST, RELEASE_PIN, cohort_columns, inventory_index, load_matching_inputs,
    load_trusted, project_truth, sample_inventories,
)
from experiments.decision_chain_matching import first_inventory_alerts, load_recovery
from vulnasof.signals.files import write_json
from vulnasof.signals.reader import SignalReader


def prepare(release, stage2, stage3, destination):
    """Build inventories, truth and first-alert indices from verified local sources."""
    reader = SignalReader(release, RELEASE_PIN)
    if reader.manifest['schema_version'] != 7 or reader.manifest['last_day'] != LAST:
        raise ValueError('Unexpected schema or final score day')
    print('Verified all schema-7 release files', flush=True)

    sampled, sampling = sample_inventories(reader.catalog['published'], point_groups(release / 'configurations.jsonl'))
    records, dictionary, named, stage2_digests = load_matching_inputs(reader, stage2)
    write_json(destination / 'inventories.json', {
        'sampling': sampling, 'sampled': sampled, 'named': named,
    })
    print('Saved 200 weighted inventory draws and the three named inventories', flush=True)

    recovery, stage3_digests = load_recovery(stage3, dictionary)
    inventories = {**sampled, **named}
    owners = inventory_index(inventories)
    cohort = cohort_columns(reader)
    truth, verifiable = project_truth(stage2 / 'final_truth.jsonl', cohort, owners)
    trusted = load_trusted(reader)
    counts = {'cohort_cves': len(cohort), 'verifiable_cves': len(verifiable),
              'trusted_cves': sum(int(trusted[column]) for column in cohort.values())}
    write_json(destination / 'inputs.json', {
        'release_manifest_sha256': reader.digest,
        'verified_release_files': reader.manifest['files'],
        'stage2': stage2_digests, 'stage3': stage3_digests, 'counts': counts,
    })
    alerts = first_inventory_alerts(records, cohort, dictionary, recovery, owners, LAST)
    print('Computed all first inventory alert days', flush=True)
    return reader, inventories, truth, verifiable, trusted, alerts
