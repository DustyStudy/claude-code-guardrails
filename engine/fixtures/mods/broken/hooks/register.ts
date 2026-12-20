// A mod that cannot load: the engine must deny.
import { missing } from './missing'

export const register = (on: Function) => on('tool.call', missing)
