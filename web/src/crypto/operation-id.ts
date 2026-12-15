export function validOperationId(id: unknown): id is string {
  return typeof id === "string" && id.length > 0 && id.length <= 256;
}
