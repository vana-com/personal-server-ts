import type { PdppSqlDatabase } from "@opendatalabs/personal-server-ts-core/pdpp";

export async function openPdppSql(snapshot?: Uint8Array) {
  const { openDatabase } = await import("#pdpp-sqlite");
  const db = await openDatabase(snapshot);
  db.run("PRAGMA foreign_keys = ON");
  let inTransaction = false;
  let revision = 0;
  return {
    get revision() {
      return revision;
    },
    get inTransaction() {
      return inTransaction;
    },
    exec(sql) {
      db.run(sql);
      revision++;
    },
    prepare(sql) {
      return {
        run(...parameters) {
          db.run(sql, parameters);
          const changes = db.getRowsModified();
          if (changes) revision++;
          return { changes };
        },
        get(...parameters) {
          const statement = db.prepare(sql, parameters);
          try {
            return statement.step() ? statement.getAsObject() : undefined;
          } finally {
            statement.free();
          }
        },
        all(...parameters) {
          const statement = db.prepare(sql, parameters);
          try {
            const rows = [];
            while (statement.step()) rows.push(statement.getAsObject());
            return rows;
          } finally {
            statement.free();
          }
        },
      };
    },
    transaction(operation) {
      return () => {
        db.run("BEGIN IMMEDIATE");
        inTransaction = true;
        try {
          const result = operation();
          db.run("COMMIT");
          return result;
        } catch (error) {
          db.run("ROLLBACK");
          throw error;
        } finally {
          inTransaction = false;
        }
      };
    },
    close() {
      db.close();
    },
    snapshot() {
      const bytes = db.export();
      // Some sql.js builds reopen the internal database during export.
      db.run("PRAGMA foreign_keys = ON");
      return bytes;
    },
  } satisfies PdppSqlDatabase & {
    snapshot(): Uint8Array;
    readonly revision: number;
  };
}
