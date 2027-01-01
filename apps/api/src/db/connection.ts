import fs from 'node:fs';
import path from 'node:path';
import initSqlJs, { type BindParams, type Database as SqlJsDatabase, type SqlValue } from 'sql.js';
import { runMigrations } from './migrations.js';

export class AegisDatabase {
  private inTransaction = false;

  constructor(
    private readonly db: SqlJsDatabase,
    private readonly filePath: string,
  ) {}

  exec(sql: string): void {
    this.db.run(sql);
    if (!this.inTransaction) {
      this.persist();
    }
  }

  run(sql: string, params: SqlValue[] = []): { changes: number } {
    this.db.run(sql, params as BindParams);
    const changes = this.db.getRowsModified();
    if (!this.inTransaction) {
      this.persist();
    }
    return { changes };
  }

  get<T extends Record<string, unknown>>(sql: string, params: SqlValue[] = []): T | undefined {
    const stmt = this.db.prepare(sql);
    try {
      stmt.bind(params as BindParams);
      if (!stmt.step()) {
        return undefined;
      }
      return stmt.getAsObject() as T;
    } finally {
      stmt.free();
    }
  }

  all<T extends Record<string, unknown>>(sql: string, params: SqlValue[] = []): T[] {
    const stmt = this.db.prepare(sql);
    const rows: T[] = [];
    try {
      stmt.bind(params as BindParams);
      while (stmt.step()) {
        rows.push(stmt.getAsObject() as T);
      }
      return rows;
    } finally {
      stmt.free();
    }
  }

  transaction<T>(fn: () => T): T {
    if (this.inTransaction) {
      return fn();
    }
    this.inTransaction = true;
    this.db.run('BEGIN TRANSACTION');
    try {
      const result = fn();
      this.db.run('COMMIT');
      this.inTransaction = false;
      this.persist();
      return result;
    } catch (error) {
      this.db.run('ROLLBACK');
      this.inTransaction = false;
      throw error;
    }
  }

  persist(): void {
    if (this.filePath === ':memory:') {
      return;
    }
    const data = this.db.export();
    fs.writeFileSync(this.filePath, Buffer.from(data));
  }

  close(): void {
    this.persist();
    this.db.close();
  }
}

export function resolveSqlitePath(databaseUrl?: string): string {
  const raw = databaseUrl ?? process.env['DATABASE_URL'] ?? 'file:./data/aegis.db';
  if (raw === ':memory:' || raw === 'file::memory:') {
    return ':memory:';
  }
  const stripped = raw.startsWith('file:') ? raw.slice('file:'.length) : raw;
  return path.resolve(process.cwd(), stripped);
}

let sqlJsPromise: ReturnType<typeof initSqlJs> | null = null;

function getSqlJs() {
  if (!sqlJsPromise) {
    sqlJsPromise = initSqlJs();
  }
  return sqlJsPromise;
}

export async function createDatabase(databaseUrl?: string): Promise<AegisDatabase> {
  const SQL = await getSqlJs();
  const dbPath = resolveSqlitePath(databaseUrl);

  let rawDb: SqlJsDatabase;
  if (dbPath !== ':memory:' && fs.existsSync(dbPath)) {
    const fileBuffer = fs.readFileSync(dbPath);
    rawDb = new SQL.Database(fileBuffer);
  } else {
    if (dbPath !== ':memory:') {
      fs.mkdirSync(path.dirname(dbPath), { recursive: true });
    }
    rawDb = new SQL.Database();
  }

  const db = new AegisDatabase(rawDb, dbPath);
  db.exec('PRAGMA foreign_keys = ON;');
  runMigrations(db);
  return db;
}
