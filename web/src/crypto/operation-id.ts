export const receiveOperationPrefix = "receive:v1:";
export const receiveOperationV2Prefix = "receive:v2:";
/** Reserved for commits delivered by the gateway; only applyCommit may use it. */
export const commitOperationPrefix = "commit:v1:";

export function validOperationId(id: unknown): id is string {
  return typeof id === "string" && id.length > 0 && id.length <= 256;
}
