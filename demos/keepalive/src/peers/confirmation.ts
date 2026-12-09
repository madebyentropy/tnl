export type ConfirmationStage =
  | "transport"
  | "status"
  | "decode"
  | "validate"
  | "wrong_run"
  | "donor_left"
  | "invitation"
  | "reverse_proof"
  | "promotion_expired";

export class ConfirmationFailure extends Error {
  readonly code = "keepalive.confirmation";
  readonly retryable = false;
  readonly stage: ConfirmationStage;
  constructor(stage: ConfirmationStage, cause?: unknown) {
    super("The inviting host did not confirm this turn.", { cause });
    this.stage = stage;
  }
}
