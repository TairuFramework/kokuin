package com.margelo.nitro.kokuin.crypto

import android.util.Log

internal class KokuinCryptoOnLoad {
  companion object {
    private const val TAG = "KokuinCryptoOnLoad"
    private var didLoad = false
    @JvmStatic
    fun initializeNative() {
      if (didLoad) return
      try {
        Log.i(TAG, "Loading KokuinCrypto C++ library...")
        System.loadLibrary("KokuinCrypto")
        Log.i(TAG, "Successfully loaded KokuinCrypto C++ library!")
        didLoad = true
      } catch (e: Error) {
        Log.e(TAG, "Failed to load KokuinCrypto C++ library! Is it properly installed and linked? " +
                    "Is the name correct? (see `CMakeLists.txt`, at `add_library(...)`)", e)
        throw e
      }
    }
  }
}
