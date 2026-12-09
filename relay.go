package main

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/hex"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"sync"
	"syscall"

	pion "github.com/pion/webrtc/v3"
	"github.com/praetorian-inc/turnt/internal/logger"
	"github.com/praetorian-inc/turnt/internal/socks"
	"github.com/praetorian-inc/turnt/internal/webrtc"
)

const (
	encryptedOfferB64 = ""
	aesKeyHex         = "" // 32 bytes hex
	answerFilePath    = "answer.txt"
)

func decryptOffer(encB64, keyHex string) (string, error) {
	key, err := hex.DecodeString(keyHex)
	if err != nil {
		return "", fmt.Errorf("hex decode key: %w", err)
	}
	switch len(key) {
	case 16, 24, 32:
	default:
		return "", fmt.Errorf("invalid AES key length %d (want 16/24/32)", len(key))
	}

	data, err := base64.StdEncoding.DecodeString(encB64)
	if err != nil {
		return "", fmt.Errorf("base64 decode ciphertext: %w", err)
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return "", fmt.Errorf("aes.NewCipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", fmt.Errorf("cipher.NewGCM: %w", err)
	}

	ns := gcm.NonceSize()
	if len(data) < ns {
		return "", fmt.Errorf("ciphertext too short")
	}
	nonce, ct := data[:ns], data[ns:]
	plain, err := gcm.Open(nil, nonce, ct, nil)
	if err != nil {
		return "", fmt.Errorf("gcm.Open: %w", err)
	}
	return string(plain), nil
}

func main() {
	verboseFlag := flag.Bool("verbose", false, "Enable verbose logging")
	flag.Parse()

	logConfig := logger.Config{
		Level:     logger.LogInfo,
		UseStdout: true,
	}
	if *verboseFlag {
		logConfig.Level = logger.LogVerbose
	}
	if err := logger.Init(logConfig); err != nil {
		fmt.Printf("Failed to initialize logger: %v\n", err)
	}
	defer logger.Close()

	fmt.Println("[+] Starting Relay...")

	offerB64, err := decryptOffer(encryptedOfferB64, aesKeyHex)
	if err != nil {
		fmt.Printf("[-] Error decrypting hardcoded offer: %v\n", err)
		return
	}

	offerPayload, err := webrtc.DecodeCompressedOffer(offerB64)
	if err != nil {
		fmt.Printf("[-] Error decoding compressed offer: %v\n", err)
		return
	}

	if len(offerPayload.ICEServers) == 0 {
		fmt.Println("[-] Error: No ICE servers found in the offer")
		return
	}

	logger.Debug("Found %d ICE server(s) in the offer", len(offerPayload.ICEServers))
	for i, server := range offerPayload.ICEServers {
		logger.Debug("   Server %d: %v", i+1, server.URLs)
	}

	fmt.Println("[i] Creating WebRTC peer connection...")
	peerConn, err := webrtc.NewPeerConnection(offerPayload.ICEServers)
	if err != nil {
		fmt.Printf("[-] Error creating peer connection: %v\n", err)
		return
	}
	if peerConn == nil {
		fmt.Println("[-] Error: Peer connection is nil despite no error returned")
		return
	}

	pc := peerConn.GetPeerConnection()
	if pc == nil {
		fmt.Println("[-] Error: Underlying PeerConnection is nil")
		return
	}

	exiting := make(chan os.Signal, 1)
	signal.Notify(exiting, syscall.SIGINT, syscall.SIGTERM)

	relay := socks.NewRelay(pc)

	shuttingDown := false
	shutdownMutex := sync.Mutex{}

	pc.OnConnectionStateChange(func(state pion.PeerConnectionState) {
		logger.Info("WebRTC connection state changed: %s", state.String())

		switch state {
		case pion.PeerConnectionStateNew:
			logger.Info("WebRTC connection initialized")
		case pion.PeerConnectionStateConnecting:
			logger.Info("WebRTC connection establishing...")
		case pion.PeerConnectionStateConnected:
			logger.Info("WebRTC connection established successfully")
		case pion.PeerConnectionStateDisconnected:
			logger.Error("WebRTC connection lost")
			logger.Error("Due to the connectionless nature of this setup, recovery is unlikely - please restart and re-pair")
			shutdownMutex.Lock()
			if shuttingDown {
				shutdownMutex.Unlock()
				return
			}
			shuttingDown = true
			shutdownMutex.Unlock()

			if relay != nil {
				relay.Close()
			}
			if pc != nil {
				pc.Close()
			}
			logger.Info("Shutdown complete, exiting...")
			os.Exit(1)
		case pion.PeerConnectionStateFailed:
			logger.Error("WebRTC connection failed and cannot recover")
			logger.Error("Please restart and re-pair the connection")
			shutdownMutex.Lock()
			if shuttingDown {
				shutdownMutex.Unlock()
				return
			}
			shuttingDown = true
			shutdownMutex.Unlock()

			if relay != nil {
				relay.Close()
			}
			if pc != nil {
				pc.Close()
			}
			logger.Info("Shutdown complete, exiting...")
			os.Exit(1)
		case pion.PeerConnectionStateClosed:
			logger.Info("WebRTC connection closed normally")
		}
	})

	if err := relay.Start(); err != nil {
		fmt.Printf("[-] Error starting relay: %v\n", err)
		return
	}

	fmt.Println("[i] Generating answer...")
	compressedAnswer, err := peerConn.HandleOfferGenerateAnswer(offerPayload)
	if err != nil {
		fmt.Printf("[-] Error generating answer: %v\n", err)
		return
	}

	answerContent := fmt.Sprintf("Answer: %s\n", compressedAnswer)
	if err := os.WriteFile(answerFilePath, []byte(answerContent), 0644); err != nil {
		fmt.Printf("[-] Error writing answer to %s: %v\n", answerFilePath, err)
	} else {
		fmt.Printf("[+] Answer written to %s\n", answerFilePath)
	}

	fmt.Println("Answer:", compressedAnswer)
	fmt.Println("[i] Waiting for WebRTC connection to establish...")

	select {
	case <-exiting:
		shutdownMutex.Lock()
		if shuttingDown {
			shutdownMutex.Unlock()
			return
		}
		shuttingDown = true
		shutdownMutex.Unlock()

		logger.Info("Received shutdown signal from operator, closing WebRTC connection with controller...")
		if relay != nil {
			relay.Close()
		}
		if pc != nil {
			pc.Close()
		}
		logger.Info("Shutdown complete, exiting...")
		os.Exit(0)
	}
}

