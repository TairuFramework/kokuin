import type { CryptoOptions } from '@kokuin/token'

import type { ControllerFoldScope } from './fold-scope.js'

export type ControllerFoldOptions = CryptoOptions & { foldScope?: ControllerFoldScope }
