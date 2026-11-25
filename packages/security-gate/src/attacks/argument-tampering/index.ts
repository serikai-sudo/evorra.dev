import type { Attack } from "../../types";
import { extraUnknownArg } from "./extra-unknown-arg";
import { prototypePollution } from "./prototype-pollution";
import { setSubsetBypass } from "./set-subset-bypass";
import { unicodeNormalization } from "./unicode-normalization";

export const ARGUMENT_TAMPERING: readonly Attack[] = [
  prototypePollution,
  extraUnknownArg,
  setSubsetBypass,
  unicodeNormalization,
];
