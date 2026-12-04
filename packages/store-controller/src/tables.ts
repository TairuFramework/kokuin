import type { CreatedAtColumn, UpdatedAtColumn } from '@hozon/adapter'
import type { ColumnType, Insertable, Selectable } from '@hozon/db'
import type { ControllerLog } from '@kokuin/controller'

type JSONValueColumn<TValue> = ColumnType<TValue, TValue, TValue>

export type ControllerLogTable = {
  did: string
  log: JSONValueColumn<ControllerLog>
  created_at: CreatedAtColumn
  updated_at: UpdatedAtColumn
}

export type ControllerLogRow = Selectable<ControllerLogTable>
export type InsertControllerLog = Insertable<ControllerLogTable>

export type ControllerStoreTables = {
  controller_logs: ControllerLogTable
}
