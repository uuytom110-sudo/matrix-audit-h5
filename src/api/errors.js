export class QueryError extends Error {
  constructor(code, message) { super(message); this.code = code }
}
