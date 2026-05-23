// Public entry point for the bundled MITRE ATT&CK external_id → STIX-id
// index. Import this separately to keep the 450KB index out of the bundle
// when ATT&CK linking isn't needed:
//
//     import { ATTACK_ID_INDEX } from 'stix21-builder/attack-index';
//     buildStixBundle(report, entities, bulk, cveEnr, llm, ATTACK_ID_INDEX);

export { ATTACK_ID_INDEX } from './attack-index.js';
export type { AttackRef } from './attack-index.js';
