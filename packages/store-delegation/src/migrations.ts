import { type Expression, type Kysely, type Migration, type MigrationContext, sql } from '@hozon/db'

import type { DelegationStoreTables } from './tables.js'

export function getDelegationMigrations(ctx: MigrationContext): Record<string, Migration> {
  const t = ctx.types
  const now = ctx.functions.now
  const p = ctx.tablePrefix

  const hlcColumn = <
    TItem extends { notNull(): TItem; modifyFront(modifier: Expression<unknown>): TItem },
  >(
    col: TItem,
  ): TItem => {
    const notNull = col.notNull()
    return ctx.kind === 'postgres' ? notNull.modifyFront(sql`collate "C"`) : notNull
  }

  const init: Migration = {
    async up(db: Kysely<DelegationStoreTables>) {
      await db.schema
        .createTable('delegation_tokens')
        .ifNotExists()
        .addColumn('jti', t.text, (col) => col.notNull())
        .addColumn('grantor', t.text, (col) => col.notNull())
        .addColumn('audience', t.text, (col) => col.notNull())
        .addColumn('token', t.text, (col) => col.notNull())
        .addColumn('resource', t.text, (col) => col.notNull())
        .addColumn('act', t.text, (col) => col.notNull())
        .addColumn('exp', t.bigint, (col) => col.notNull())
        .addColumn('superseded', 'integer', (col) => col.defaultTo(0).notNull())
        .addColumn('hlc', t.text, hlcColumn)
        .addColumn('created_at', t.timestamp, (col) => col.defaultTo(now).notNull())
        .addColumn('updated_at', t.timestamp)
        .addPrimaryKeyConstraint(`${p}_delegation_tokens_pkey`, [
          'grantor',
          'audience',
          'resource',
          'jti',
        ])
        .execute()

      await db.schema
        .createIndex(`${p}_delegation_tokens_active_key_idx`)
        .ifNotExists()
        .unique()
        .on('delegation_tokens')
        .columns(['grantor', 'audience', 'resource'])
        .where(sql.ref('superseded'), '=', 0)
        .execute()

      await db.schema
        .createIndex(`${p}_delegation_tokens_grantor_audience_idx`)
        .ifNotExists()
        .on('delegation_tokens')
        .columns(['grantor', 'audience'])
        .execute()

      await db.schema
        .createIndex(`${p}_delegation_tokens_audience_exp_idx`)
        .ifNotExists()
        .on('delegation_tokens')
        .columns(['audience', 'exp'])
        .execute()

      await db.schema
        .createIndex(`${p}_delegation_tokens_jti_idx`)
        .ifNotExists()
        .on('delegation_tokens')
        .column('jti')
        .execute()

      await db.schema
        .createTable('revoked_capabilities')
        .ifNotExists()
        .addColumn('jti', t.text, (col) => col.notNull())
        .addColumn('revoker_did', t.text, (col) => col.notNull())
        .addColumn('revoked_iat', t.bigint, (col) => col.notNull())
        .addColumn('revocation_token', t.text, (col) => col.notNull())
        .addColumn('verified_at', t.bigint)
        .addColumn('cap_exp', t.bigint)
        .addColumn('hlc', t.text, hlcColumn)
        .addColumn('created_at', t.timestamp, (col) => col.defaultTo(now).notNull())
        .addColumn('updated_at', t.timestamp)
        .addPrimaryKeyConstraint(`${p}_revoked_capabilities_pkey`, ['jti', 'revoker_did'])
        .execute()

      await db.schema
        .createIndex(`${p}_revoked_capabilities_verified_cap_exp_idx`)
        .ifNotExists()
        .on('revoked_capabilities')
        .columns(['verified_at', 'cap_exp'])
        .execute()
    },

    async down(db: Kysely<DelegationStoreTables>) {
      await db.schema.dropTable('revoked_capabilities').ifExists().execute()
      await db.schema.dropTable('delegation_tokens').ifExists().execute()
    },
  }

  return { '0-init': init }
}
