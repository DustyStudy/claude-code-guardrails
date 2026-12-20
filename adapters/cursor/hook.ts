// Entry point: the agent runs this with the hook payload on stdin. Tests import adapter.ts.
import { run } from '../core.ts'
import { handle } from './adapter.ts'

run(handle)
