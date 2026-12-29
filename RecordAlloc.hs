{-# LANGUAGE OverloadedStrings #-}

module Main (main) where

import Control.Concurrent (forkIO, killThread, newEmptyMVar, putMVar, takeMVar)
import Control.Monad
import qualified Data.ByteString as B
import qualified Data.ByteString.Lazy as LB
import Data.IORef
import Data.Word (Word8)
import Foreign.Marshal.Alloc (mallocBytes)
import Foreign.Ptr (Ptr)
import GHC.Stats (RTSStats (..), getRTSStats)
import qualified Network.Socket as S
import qualified Network.Socket.ByteString as SB
import qualified Network.TLS as T
import qualified Network.TLS.Extra.Cipher as TE
import System.Environment (getArgs)
import System.Mem (getAllocationCounter, performMajorGC)

supported :: String -> String -> T.Supported
supported ver cipher =
  T.defaultSupported
    { T.supportedVersions = [if ver == "tls13" then T.TLS13 else T.TLS12],
      T.supportedCiphers = [c]
    }
  where
    c = case (ver, cipher) of
      ("tls13", "chacha") -> TE.cipher13_CHACHA20_POLY1305_SHA256
      ("tls12", "aesgcm") -> TE.cipher_ECDHE_RSA_WITH_AES_128_GCM_SHA256
      _ -> error "version or cipher"

recvExactly :: S.Socket -> Int -> IO B.ByteString
recvExactly sock = fmap B.concat . go
  where
    go 0 = pure []
    go n = SB.recv sock n >>= \s -> if B.null s then pure [] else (s :) <$> go (n - B.length s)

measure :: IO a -> IO (Double, Double)
measure action = do
  performMajorGC
  a0 <- allocated_bytes <$> getRTSStats
  t0 <- getAllocationCounter
  _ <- action
  t1 <- getAllocationCounter
  a1 <- allocated_bytes <$> getRTSStats
  pure (fromIntegral (a1 - a0), fromIntegral (t0 - t1))

main :: IO ()
main = do
  [label, ver, cipher, cert, key, nStr] <- getArgs
  let n = read nStr :: Int
      size = 16384
      block = B.replicate size 120
  (cs, ss) <- S.socketPair S.AF_UNIX S.Stream S.defaultProtocol
  captured <- newIORef Nothing
  cred <- either error id <$> T.credentialLoadX509 cert key
  let serverBackend =
        T.Backend
          { T.backendFlush = pure (),
            T.backendClose = S.close ss,
            T.backendSend = \b -> readIORef captured >>= maybe (SB.sendAll ss b) (writeIORef captured . Just . (b :)),
            T.backendRecv = recvExactly ss
          }
      serverParams = T.defaultParamsServer {T.serverShared = T.defaultShared {T.sharedCredentials = T.Credentials [cred]}, T.serverSupported = supported ver cipher}
      clientParams = (T.defaultParamsClient "localhost" "") {T.clientHooks = T.defaultClientHooks {T.onServerCertificate = \_ _ _ _ -> pure []}, T.clientSupported = supported ver cipher}
  sctx <- T.contextNew serverBackend serverParams
  cctx <- T.contextNew cs clientParams
  serverDone <- newEmptyMVar
  _ <- forkIO $ T.handshake sctx >> putMVar serverDone ()
  T.handshake cctx
  takeMVar serverDone
  drainBuf <- mallocBytes 65536 :: IO (Ptr Word8)
  drain <- forkIO . forever $ S.recvBuf ss drainBuf 65536
  (sendRts, sendThread) <- measure $ replicateM_ n $ T.sendData cctx (LB.fromStrict block)
  killThread drain
  writeIORef captured (Just [])
  replicateM_ n $ T.sendData sctx (LB.fromStrict block)
  records <- maybe [] reverse <$> readIORef captured
  writeIORef captured Nothing
  _ <- forkIO $ mapM_ (SB.sendAll ss) records
  received <- newIORef (0 :: Int)
  let loop = do
        got <- readIORef received
        when (got < n * size) $ do
          s <- T.recvData cctx
          writeIORef received (got + B.length s)
          unless (B.null s) loop
  (recvRts, recvThread) <- measure loop
  got <- readIORef received
  let per x = x / fromIntegral n
  putStrLn $
    label <> " " <> ver <> " " <> cipher <> " records " <> show n <> " received " <> show got
      <> " send_rts " <> show (per sendRts) <> " send_thread " <> show (per sendThread)
      <> " recv_rts " <> show (per recvRts) <> " recv_thread " <> show (per recvThread)
