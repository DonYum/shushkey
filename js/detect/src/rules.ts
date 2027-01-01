import rawRules from "../../../rules/rules.json";
import type { RuleSet } from "./types.js";

/** Canonical rules loaded synchronously from rules/rules.json. */
export const defaultRules: RuleSet = rawRules as RuleSet;
