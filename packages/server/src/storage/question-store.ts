/**
 * SQLite-backed store for derivative question registrations. Lives in the
 * same index.db as the data index; its own table, created on first use
 * (CREATE TABLE IF NOT EXISTS), so no index schema version bump.
 */

import type Database from "better-sqlite3";
import { randomUUID } from "node:crypto";
import {
  matchesQuestionFilter,
  type AnswerShape,
  type QuestionErrorCode,
  type QuestionRegisteredBy,
  type QuestionRegistration,
  type QuestionStore,
  type StoredQuestionRegistration,
} from "@opendatalabs/personal-server-ts-core/derivatives";

const CREATE_TABLE_SQL = `
CREATE TABLE IF NOT EXISTS derivative_questions (
  question_id TEXT PRIMARY KEY,
  generation TEXT NOT NULL,
  derived_scope TEXT NOT NULL,
  source_scopes TEXT NOT NULL,
  question TEXT NOT NULL,
  model TEXT,
  answer_shape TEXT,
  recompute TEXT NOT NULL DEFAULT 'on-change',
  registered_by TEXT NOT NULL,
  status TEXT NOT NULL,
  error TEXT,
  error_code TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  last_computed_at TEXT,
  derived_version INTEGER,
  derived_collected_at TEXT
)`;

/**
 * Databases created before the column existed migrate in place. ALTER is
 * guarded by a pragma check because SQLite has no ADD COLUMN IF NOT EXISTS;
 * existing rows read back as null (pre-classification failures).
 */
function ensureErrorCodeColumn(db: Database.Database): void {
  const columns = db
    .prepare("PRAGMA table_info(derivative_questions)")
    .all() as Array<{ name: string }>;
  if (columns.some((column) => column.name === "error_code")) return;
  db.exec("ALTER TABLE derivative_questions ADD COLUMN error_code TEXT");
}

/**
 * Same in-place migration for the declared answer shape (stored as its
 * JSON): rows written before it existed read back as null, which is the
 * free-text answer the question was registered with.
 */
function ensureAnswerShapeColumn(db: Database.Database): void {
  const columns = db
    .prepare("PRAGMA table_info(derivative_questions)")
    .all() as Array<{ name: string }>;
  if (columns.some((column) => column.name === "answer_shape")) return;
  db.exec("ALTER TABLE derivative_questions ADD COLUMN answer_shape TEXT");
}

const CREATE_INDEX_SQL =
  "CREATE INDEX IF NOT EXISTS idx_derivative_questions_derived_scope ON derivative_questions (derived_scope)";

// Databases created before the recompute policy existed migrate in place;
// their registrations keep the old follow-every-change behavior.
const ADD_RECOMPUTE_COLUMN_SQL =
  "ALTER TABLE derivative_questions ADD COLUMN recompute TEXT NOT NULL DEFAULT 'on-change'";

interface Row {
  question_id: string;
  generation: string;
  derived_scope: string;
  source_scopes: string;
  question: string;
  model: string | null;
  answer_shape: string | null;
  recompute: QuestionRegistration["recompute"];
  registered_by: string;
  status: QuestionRegistration["status"];
  error: string | null;
  error_code: string | null;
  created_at: string;
  updated_at: string;
  last_computed_at: string | null;
  derived_version: number | null;
  derived_collected_at: string | null;
}

function toRegistration(row: Row): StoredQuestionRegistration {
  return {
    questionId: row.question_id,
    generation: row.generation,
    derivedScope: row.derived_scope,
    sourceScopes: JSON.parse(row.source_scopes) as string[],
    question: row.question,
    model: row.model,
    answerShape: row.answer_shape
      ? (JSON.parse(row.answer_shape) as AnswerShape)
      : null,
    recompute: row.recompute,
    registeredBy: JSON.parse(row.registered_by) as QuestionRegisteredBy,
    status: row.status,
    error: row.error,
    errorCode: (row.error_code as QuestionErrorCode | null) ?? null,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
    lastComputedAt: row.last_computed_at,
    derivedVersion: row.derived_version,
    derivedCollectedAt: row.derived_collected_at,
  };
}

export function createSqliteQuestionStore(
  db: Database.Database,
): QuestionStore {
  db.exec(CREATE_TABLE_SQL);
  ensureErrorCodeColumn(db);
  ensureAnswerShapeColumn(db);
  db.exec(CREATE_INDEX_SQL);
  const columns = db
    .prepare("PRAGMA table_info(derivative_questions)")
    .all() as Array<{ name: string }>;
  if (!columns.some((column) => column.name === "recompute")) {
    db.exec(ADD_RECOMPUTE_COLUMN_SQL);
  }
  if (!columns.some((column) => column.name === "generation")) {
    db.transaction(() => {
      db.exec("ALTER TABLE derivative_questions ADD COLUMN generation TEXT");
      db.exec(
        "UPDATE derivative_questions SET generation = lower(hex(randomblob(16)))",
      );
    })();
  }

  const listAll = db.prepare(
    "SELECT * FROM derivative_questions ORDER BY created_at ASC, question_id ASC",
  );
  // The status route polls list({ derivedScope }) on every reader request;
  // this is the query idx_derivative_questions_derived_scope exists for.
  const listByDerivedScope = db.prepare(
    "SELECT * FROM derivative_questions WHERE derived_scope = ? ORDER BY created_at ASC, question_id ASC",
  );
  const getOne = db.prepare(
    "SELECT * FROM derivative_questions WHERE question_id = ?",
  );
  const insertOne = db.prepare(`
    INSERT INTO derivative_questions (
      question_id, generation, derived_scope, source_scopes, question, model, answer_shape,
      recompute, registered_by, status, error, error_code, created_at, updated_at,
      last_computed_at, derived_version, derived_collected_at
    ) VALUES (
      @question_id, @generation, @derived_scope, @source_scopes, @question, @model,
      @answer_shape, @recompute, @registered_by, @status, @error, @error_code,
      @created_at, @updated_at,
      @last_computed_at, @derived_version, @derived_collected_at
    )`);
  const updateOne = db.prepare(`
    UPDATE derivative_questions SET
      status = @status,
      error = @error,
      error_code = @error_code,
      updated_at = @updated_at,
      last_computed_at = @last_computed_at,
      derived_version = @derived_version,
      derived_collected_at = @derived_collected_at
    WHERE question_id = @question_id AND generation = @generation`);
  const deleteOne = db.prepare(
    "DELETE FROM derivative_questions WHERE question_id = ?",
  );

  return {
    async list(filter) {
      const rows =
        filter?.derivedScope !== undefined
          ? (listByDerivedScope.all(filter.derivedScope) as Row[])
          : (listAll.all() as Row[]);
      return rows
        .map(toRegistration)
        .filter((registration) => matchesQuestionFilter(registration, filter));
    },
    async get(questionId) {
      const row = getOne.get(questionId) as Row | undefined;
      return row ? toRegistration(row) : null;
    },
    async insert(registration) {
      insertOne.run({
        question_id: registration.questionId,
        generation: randomUUID(),
        derived_scope: registration.derivedScope,
        source_scopes: JSON.stringify(registration.sourceScopes),
        question: registration.question,
        model: registration.model,
        answer_shape: registration.answerShape
          ? JSON.stringify(registration.answerShape)
          : null,
        recompute: registration.recompute,
        registered_by: JSON.stringify(registration.registeredBy),
        status: registration.status,
        error: registration.error,
        error_code: registration.errorCode,
        created_at: registration.createdAt,
        updated_at: registration.updatedAt,
        last_computed_at: registration.lastComputedAt,
        derived_version: registration.derivedVersion,
        derived_collected_at: registration.derivedCollectedAt,
      });
    },
    async update(questionId, patch, expectedGeneration) {
      const current = getOne.get(questionId) as Row | undefined;
      if (
        !current ||
        (expectedGeneration !== undefined &&
          current.generation !== expectedGeneration)
      )
        return null;
      const merged = { ...toRegistration(current), ...patch };
      const updated = updateOne.run({
        question_id: questionId,
        generation: current.generation,
        status: merged.status,
        error: merged.error,
        error_code: merged.errorCode ?? null,
        updated_at: merged.updatedAt,
        last_computed_at: merged.lastComputedAt,
        derived_version: merged.derivedVersion,
        derived_collected_at: merged.derivedCollectedAt,
      });
      return updated.changes > 0 ? merged : null;
    },
    async delete(questionId) {
      return deleteOne.run(questionId).changes > 0;
    },
  };
}
