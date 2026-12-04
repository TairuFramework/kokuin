export type KeyEntry<PrivateKeyType> = {
  readonly keyID: string
  getAsync(): Promise<PrivateKeyType | null>
  provideAsync(): Promise<PrivateKeyType>
}

export type MutableKeyEntry<PrivateKeyType> = KeyEntry<PrivateKeyType> & {
  setAsync(privateKey: PrivateKeyType): Promise<void>
  removeAsync(): Promise<void>
}

export type KeyStore<
  PrivateKeyType,
  EntryType extends KeyEntry<PrivateKeyType> = KeyEntry<PrivateKeyType>,
> = {
  entry(keyID: string): EntryType
}
