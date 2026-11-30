CREATE TABLE IF NOT EXISTS openmls_encryption_keys (
    provider_version INTEGER NOT NULL,
    public_key BLOB PRIMARY KEY,
    key_pair BLOB NOT NULL
);

CREATE TABLE IF NOT EXISTS openmls_epoch_keys_pairs (
    provider_version INTEGER NOT NULL,
    group_id BLOB NOT NULL,
    epoch_id BLOB NOT NULL,
    leaf_index INTEGER NOT NULL,
    key_pairs BLOB NOT NULL,
    PRIMARY KEY (group_id, epoch_id, leaf_index)
);

CREATE TABLE IF NOT EXISTS openmls_group_data (
    provider_version INTEGER NOT NULL,
    group_id BLOB NOT NULL,
    data_type TEXT NOT NULL CHECK (data_type IN (
        'join_group_config',
        'tree',
        'interim_transcript_hash',
        'context',
        'confirmation_tag',
        'group_state',
        'message_secrets',
        'resumption_psk_store',
        'own_leaf_index',
        'use_ratchet_tree_extension',
        'group_epoch_secrets'
    )),
    group_data BLOB NOT NULL,
    PRIMARY KEY (group_id, data_type)
);

CREATE TABLE IF NOT EXISTS openmls_key_packages (
    provider_version INTEGER NOT NULL,
    key_package_ref BLOB PRIMARY KEY,
    key_package BLOB NOT NULL
);

CREATE TABLE IF NOT EXISTS openmls_own_leaf_nodes (
    provider_version INTEGER NOT NULL,
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    group_id BLOB NOT NULL,
    leaf_node BLOB NOT NULL
);

CREATE TABLE IF NOT EXISTS openmls_proposals (
    provider_version INTEGER NOT NULL,
    group_id BLOB NOT NULL,
    proposal_ref BLOB NOT NULL,
    proposal BLOB NOT NULL,
    PRIMARY KEY (group_id, proposal_ref)
);

CREATE TABLE IF NOT EXISTS openmls_psks (
    provider_version INTEGER NOT NULL,
    psk_id BLOB PRIMARY KEY,
    psk_bundle BLOB NOT NULL
);

CREATE TABLE IF NOT EXISTS openmls_signature_keys (
    provider_version INTEGER NOT NULL,
    public_key BLOB PRIMARY KEY,
    signature_key BLOB NOT NULL
);

-- Create new table that allows for application export tree data
CREATE TABLE openmls_group_data_new (
    provider_version INTEGER NOT NULL,
    group_id BLOB NOT NULL,
    data_type TEXT NOT NULL CHECK (data_type IN (
        'join_group_config',
        'tree',
        'interim_transcript_hash',
        'context',
        'confirmation_tag',
        'group_state',
        'message_secrets',
        'resumption_psk_store',
        'own_leaf_index',
        'use_ratchet_tree_extension',
        'group_epoch_secrets',
        'application_export_tree'
    )),
    group_data BLOB NOT NULL,
    PRIMARY KEY (group_id, data_type)
);

-- Copy existing data to the new table
INSERT INTO openmls_group_data_new (provider_version, group_id, data_type, group_data)
SELECT provider_version, group_id, data_type, group_data
FROM openmls_group_data;

-- Drop the old table
DROP TABLE openmls_group_data;

-- Rename the new table to the original name
ALTER TABLE openmls_group_data_new RENAME TO openmls_group_data;
-- Create new table for virtual clients key material
CREATE TABLE vc_emulation_group_secrets (
    provider_version INTEGER NOT NULL,
    epoch_id BLOB NOT NULL,
    secret_type TEXT NOT NULL CHECK (secret_type IN (
        'pprf',
        'emulation_epoch_state'
    )),
    vc_secret BLOB NOT NULL,
    PRIMARY KEY (epoch_id, secret_type)
);

-- Bindings between higher-level groups and emulation epochs for the
-- virtual-clients reuse-guard derivation. One row per higher-level group,
-- holding the serialized per-epoch binding record: for each recent epoch of
-- the group, the emulation epoch whose virtual-client LeafNode was active at
-- that epoch. Updated on every commit merged on the higher-level group.
CREATE TABLE vc_emulation_bindings (
    provider_version INTEGER NOT NULL,
    group_id BLOB NOT NULL,
    bindings BLOB NOT NULL,
    PRIMARY KEY (group_id)
);

-- Per-emulation-epoch Virtual Client Operation Secret Tree. One row per
-- emulation epoch, holding the serialized tree (node secrets plus per-leaf
-- operation ratchets). Written back after every ratchet advance, stored
-- separately from the static emulation epoch state so per-operation writes
-- do not rewrite the static fields.
CREATE TABLE vc_operation_trees (
    provider_version INTEGER NOT NULL,
    epoch_id BLOB NOT NULL,
    operation_tree BLOB NOT NULL,
    PRIMARY KEY (epoch_id)
);

-- Per-KeyPackage material a sibling retains when it processes a
-- KeyPackageUpload. One row per KeyPackage reference, holding the emulation
-- epoch the KeyPackage belongs to and the per-KeyPackage seed secret needed to
-- rederive its keys. Deleted together with the KeyPackage it describes. The
-- epoch_id column lets an emulation epoch's state stay alive while KeyPackages
-- derived from it can still be welcomed.
CREATE TABLE vc_retained_key_package_material (
    provider_version INTEGER NOT NULL,
    key_package_ref BLOB NOT NULL,
    epoch_id BLOB NOT NULL,
    record BLOB NOT NULL,
    PRIMARY KEY (key_package_ref)
);

CREATE INDEX vc_retained_key_package_material_epoch_id
    ON vc_retained_key_package_material (epoch_id);

-- The emulation epoch an emulation group registered for its current group
-- epoch. One row per emulation group, holding the serialized registration
-- record (group epoch plus derived emulation epoch id). Written by
-- register_vc_emulation_epoch so a repeated call in the same group epoch
-- returns the existing epoch id instead of consuming the forward-secure
-- exporter again.
CREATE TABLE registered_vc_emulation_epochs (
    provider_version INTEGER NOT NULL,
    group_id BLOB NOT NULL,
    registration BLOB NOT NULL,
    PRIMARY KEY (group_id)
);

CREATE TABLE IF NOT EXISTS agentconnect_records (key BLOB PRIMARY KEY NOT NULL, value BLOB NOT NULL); CREATE TABLE IF NOT EXISTS agentconnect_journal (scope BLOB NOT NULL, key TEXT NOT NULL, group_id BLOB NOT NULL, hash TEXT NOT NULL, at INTEGER NOT NULL, result BLOB, context BLOB, PRIMARY KEY (scope, key)); CREATE INDEX IF NOT EXISTS agentconnect_journal_group ON agentconnect_journal (group_id);
