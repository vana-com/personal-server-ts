type SqlParameter = string | number | null;
interface PdppSqlStatement {
  run(...parameters: SqlParameter[]): { changes: number };
  get(...parameters: SqlParameter[]): unknown;
  all(...parameters: SqlParameter[]): unknown[];
}

export interface PdppSqlDatabase {
  readonly inTransaction: boolean;
  exec(sql: string): unknown;
  prepare(sql: string): PdppSqlStatement;
  transaction<T>(operation: () => T): () => T;
  close(): void;
}
