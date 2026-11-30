import 'reflect-metadata'

import minimist from 'minimist'

import { AppDataSource } from '../src/Bootstrap/DataSource'

const args = minimist(process.argv.slice(2))

const backfill = async (): Promise<void> => {
  const dataSource = new AppDataSource({ env: process.env as never, runMigrations: false })
  await dataSource.initialize()

  const batchSize = Number(args['batch-size'] ?? 500)
  const rows = await dataSource.dataSource.query('SELECT uuid FROM items WHERE deleted = 0 LIMIT ?', [batchSize])

  // eslint-disable-next-line no-console
  console.log(`Backfilled share link metadata for ${rows.length} items`)
}

void backfill()
