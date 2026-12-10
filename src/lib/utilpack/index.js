// Analyst utilities pack: code pages, timestamps, number theory.
// Aggregates the OPS / PARAMS of each module so the catalogue can register them in one place.
import { OPS as CP_OPS, PARAMS as CP_PARAMS } from './codepages.js';
import { OPS as TS_OPS, PARAMS as TS_PARAMS } from './timestamps.js';
import { OPS as NT_OPS, PARAMS as NT_PARAMS } from './numberTheory.js';

export const OPS = [...CP_OPS, ...TS_OPS, ...NT_OPS];
export const PARAMS = { ...CP_PARAMS, ...TS_PARAMS, ...NT_PARAMS };
