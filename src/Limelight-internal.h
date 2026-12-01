#pragma once

#include "Platform.h"
#include "Limelight.h"
#include "PlatformSockets.h"
#include "PlatformThreads.h"
#include "PlatformCrypto.h"
#include "Video.h"
#include "Input.h"
#include "RtpAudioQueue.h"
#include "RtpVideoQueue.h"
#include "ByteBuffer.h"

#include <enet/enet.h>

// Common globals
extern char* RemoteAddrString;
extern struct sockaddr_storage RemoteAddr;
extern struct sockaddr_storage LocalAddr;
extern SOCKADDR_LEN AddrLen;
extern int AppVersionQuad[4];
extern STREAM_CONFIGURATION StreamConfig;
extern CONNECTION_LISTENER_CALLBACKS ListenerCallbacks;
extern DECODER_RENDERER_CALLBACKS VideoCallbacks;
extern AUDIO_RENDERER_CALLBACKS AudioCallbacks;
extern AUDIO_CAPTURE_CALLBACKS AudioCaptureCallbacks;
extern int NegotiatedVideoFormat;
extern volatile bool ConnectionInterrupted;
extern bool HighQualitySurroundSupported;
extern bool HighQualitySurroundEnabled;
extern OPUS_MULTISTREAM_CONFIGURATION NormalQualityOpusConfig;
extern OPUS_MULTISTREAM_CONFIGURATION HighQualityOpusConfig;
extern int AudioPacketDuration;
extern bool AudioEncryptionEnabled;
extern bool ReferenceFrameInvalidationSupported;

extern uint16_t RtspPortNumber;
extern uint16_t ControlPortNumber;

extern uint32_t VideoStatTotalDataPackets;
extern uint32_t VideoStatTotalParityPackets;
extern uint32_t VideoStatReceivedDataPackets;
extern uint32_t VideoStatReceivedParityPackets;
extern uint32_t VideoStatSentParityPackets;
extern uint32_t VideoStatFramesRecovered;
extern uint32_t VideoStatFramesLost;
extern uint32_t VideoStatIdrRequests;
extern uint32_t VideoStatRfiRequests;
extern uint32_t VideoStatFramesDelivered;
extern uint64_t VideoStatBytesReceived;
extern bool AbrNegotiated;
extern uint16_t AudioPortNumber;
extern uint16_t MicPortNumber;
extern uint16_t VideoPortNumber;

// OnePlay test hooks, set only by the test client (OnePlayStreamingService
// tests/harness/opc_test_client). Every one is 0 in a normal client, which then behaves
// exactly as without them.
// Nonzero: use this port instead of the one the host gave in RTSP SETUP (a local relay).
extern uint16_t OnePlayForceAudioPort;
extern uint16_t OnePlayForceVideoPort;
extern uint16_t OnePlayForceControlPort;
// Simulated loss on received video: drop this many packets in 10000 at random, and/or
// drop everything for OnePlayBlackoutMs out of every OnePlayBlackoutPeriodMs.
extern uint32_t OnePlayDropBp;
extern uint32_t OnePlayBlackoutMs;
extern uint32_t OnePlayBlackoutPeriodMs;
// Packets the two above dropped this connection.
extern uint64_t OnePlayInjectedDrops;

extern SS_PING AudioPingPayload;
extern SS_PING VideoPingPayload;
extern uint32_t ControlConnectData;

extern uint32_t SunshineFeatureFlags;

// Encryption flags shared by Sunshine and Moonlight in RTSP
#define SS_ENC_CONTROL_V2 0x01
#define SS_ENC_VIDEO 0x02
#define SS_ENC_AUDIO 0x04

extern uint32_t EncryptionFeaturesSupported;
extern uint32_t EncryptionFeaturesRequested;
extern uint32_t EncryptionFeaturesEnabled;

// ENet channel ID values
#define CTRL_CHANNEL_GENERIC      0x00
#define CTRL_CHANNEL_URGENT       0x01 // IDR and reference frame invalidation requests
#define CTRL_CHANNEL_KEYBOARD     0x02
#define CTRL_CHANNEL_MOUSE        0x03
#define CTRL_CHANNEL_PEN          0x04
#define CTRL_CHANNEL_TOUCH        0x05
#define CTRL_CHANNEL_UTF8         0x06
#define CTRL_CHANNEL_GAMEPAD_BASE 0x10 // 0x10 to 0x1F by controller index
#define CTRL_CHANNEL_SENSOR_BASE  0x20 // 0x20 to 0x2F by controller index
#define CTRL_CHANNEL_COUNT        0x30

extern uint32_t SunshineFeatureFlags;

// ENet channel ID values
#define CTRL_CHANNEL_GENERIC      0x00
#define CTRL_CHANNEL_URGENT       0x01 // IDR and reference frame invalidation requests
#define CTRL_CHANNEL_KEYBOARD     0x02
#define CTRL_CHANNEL_MOUSE        0x03
#define CTRL_CHANNEL_PEN          0x04
#define CTRL_CHANNEL_TOUCH        0x05
#define CTRL_CHANNEL_UTF8         0x06
#define CTRL_CHANNEL_GAMEPAD_BASE 0x10 // 0x10 to 0x1F by controller index
#define CTRL_CHANNEL_SENSOR_BASE  0x20 // 0x20 to 0x2F by controller index
#define CTRL_CHANNEL_COUNT        0x30

#ifndef UINT24_MAX
#define UINT24_MAX 0xFFFFFF
#endif

#define U16(x) ((unsigned short) ((x) & UINT16_MAX))
#define U24(x) ((unsigned int) ((x) & UINT24_MAX))
#define U32(x) ((unsigned int) ((x) & UINT32_MAX))

#define isBefore16(x, y) (U16((x) - (y)) > (UINT16_MAX/2))
#define isBefore24(x, y) (U24((x) - (y)) > (UINT24_MAX/2))
#define isBefore32(x, y) (U32((x) - (y)) > (UINT32_MAX/2))

#define APP_VERSION_AT_LEAST(a, b, c)                                                       \
    ((AppVersionQuad[0] > (a)) ||                                                           \
     (AppVersionQuad[0] == (a) && AppVersionQuad[1] > (b)) ||                               \
     (AppVersionQuad[0] == (a) && AppVersionQuad[1] == (b) && AppVersionQuad[2] >= (c)))

#define IS_SUNSHINE() (AppVersionQuad[3] < 0)

// Client feature flags for x-ml-general.featureFlags SDP attribute
#define ML_FF_FEC_STATUS 0x01 // Client sends SS_FRAME_FEC_STATUS for frame losses
#define ML_FF_SESSION_ID_V1 0x02 // Client supports X-SS-Ping-Payload and X-SS-Connect-Data

// OnePlay adaptive bitrate. Must match the host's src/abr_protocol.h.
#define SS_FF_ONEPLAY_ABR 0x01000000 // Host adapts bitrate on request (x-ss-general.featureFlags)
#define ML_FF_ONEPLAY_ABR 0x01000000 // Client sends ABR reports, accepts ABR status
#define SS_ABR_REPORT_PTYPE 0x55A0
#define SS_ABR_STATUS_PTYPE 0x55A1
#define ABR_REPORT_SIZE 72
#define ABR_STATUS_SIZE 40
#define ABR_REPORT_INTERVAL_MS 250

// OnePlay microphone on the encrypted control stream. Must match the host's src/stream.h.
// The message is MIC_DATA_HEADER_SIZE bytes - version (MIC_DATA_VERSION), flags (0) and a
// 16-bit little-endian sequence number - followed by one Opus packet.
#define SS_FF_ONEPLAY_MIC 0x02000000 // Host takes the mic as SS_MIC_DATA_PTYPE (x-ss-general.featureFlags)
#define SS_MIC_DATA_PTYPE 0x5507
#define MIC_DATA_VERSION 1
#define MIC_DATA_HEADER_SIZE 4
#define MIC_DATA_MAX_OPUS_BYTES 1000 // 10 ms of Opus at its 510 kbps maximum is under 640

// OnePlay on-screen keyboard state, client to host. Must match the host's src/stream.h.
// Two bytes: version (KEYBOARD_STATE_VERSION) and visible (0 or 1).
#define SS_FF_ONEPLAY_KEYBOARD_STATE 0x04000000 // Host takes SS_KEYBOARD_STATE_PTYPE (x-ss-general.featureFlags)
#define SS_KEYBOARD_STATE_PTYPE 0x5508
#define KEYBOARD_STATE_VERSION 1
#define KEYBOARD_STATE_SIZE 2

bool abrWantedForConnection(int* minBitrateKbps);
void abrInitialize(void);
void abrOnFrameStart(uint32_t rtpTimestamp, uint64_t receiveTimeMs);
int abrBuildReport(char* buffer, int bufferSize, uint64_t nowMs);
void abrHandleHostStatus(const char* payload, int length);

#define UDP_RECV_POLL_TIMEOUT_MS 100

// At this value or above, we will request high quality audio unless CAPABILITY_SLOW_OPUS_DECODER
// is set on the audio renderer.
#define HIGH_AUDIO_BITRATE_THRESHOLD 15000

// Below this value, we will request 20 ms audio frames to reduce bandwidth if the audio
// renderer sets CAPABILITY_SUPPORTS_ARBITRARY_AUDIO_DURATION.
#define LOW_AUDIO_BITRATE_TRESHOLD 5000

// Internal macro for checking the magic byte of the audio configuration value
#define MAGIC_BYTE_FROM_AUDIO_CONFIG(x) ((x) & 0xFF)

int serviceEnetHost(ENetHost* client, ENetEvent* event, enet_uint32 timeoutMs);
int gracefullyDisconnectEnetPeer(ENetHost* host, ENetPeer* peer, enet_uint32 lingerTimeoutMs);
int extractVersionQuadFromString(const char* string, int* quad);
bool isReferenceFrameInvalidationSupportedByDecoder(void);
bool isReferenceFrameInvalidationEnabled(void);
void* extendBuffer(void* ptr, size_t newSize);

void fixupMissingCallbacks(PDECODER_RENDERER_CALLBACKS* drCallbacks, PAUDIO_RENDERER_CALLBACKS* arCallbacks,
    PAUDIO_CAPTURE_CALLBACKS* acCallbacks, PCONNECTION_LISTENER_CALLBACKS* clCallbacks);
void setRecorderCallbacks(PDECODER_RENDERER_CALLBACKS drCallbacks, PAUDIO_RENDERER_CALLBACKS arCallbacks);

char* getSdpPayloadForStreamConfig(int rtspClientVersion, int* length);

int initializeControlStream(void);
int startControlStream(void);
int stopControlStream(void);
void destroyControlStream(void);
void connectionDetectedFrameLoss(uint32_t startFrame, uint32_t endFrame);
void connectionReceivedCompleteFrame(uint32_t frameIndex);
void connectionSawFrame(uint32_t frameIndex);
void connectionSendFrameFecStatus(PSS_FRAME_FEC_STATUS fecStatus);
int sendInputPacketOnControlStream(unsigned char* data, int length, uint8_t channelId, uint32_t flags, bool moreData);
int sendMicStatusPacketOnControlStream(unsigned char* data, int lenght);
bool micUsesControlStream(void);
int sendMicDataOnControlStream(const unsigned char* data, int length);
void flushInputOnControlStream(void);
bool isControlDataInTransit(void);
bool isKeyboardDataInTransit(void);

#ifdef DYNAMIC_PORTS
int performRtspHandshake(PSERVER_INFORMATION serverInfo, PORT_DETAILS ports);
#else
int performRtspHandshake(PSERVER_INFORMATION serverInfo);
#endif

void initializeVideoDepacketizer(int pktSize);
void destroyVideoDepacketizer(void);
void queueRtpPacket(PRTPV_QUEUE_ENTRY queueEntry);
void stopVideoDepacketizer(void);
void requestDecoderRefresh(void);
void notifyFrameLost(unsigned int frameNumber, bool speculative);

void initializeVideoStream(void);
void destroyVideoStream(void);
void notifyKeyFrameReceived(void);
int startVideoStream(void* rendererContext, int drFlags);
void stopVideoStream(void);

int initializeAudioStream(void);
int notifyAudioPortNegotiationComplete(void);
void destroyAudioStream(void);
int startAudioStream(void* audioContext, int arFlags);
void stopAudioStream(void);

#define FLAG_MIC_ENABLED (1 << 0)
// #ifdef Q_OS_WIN32
int initializeAudioCaptureStream(void);
int notifyAudioCapturePortNegotiationComplete(void);
void destroyAudioCaptureStream(void);
int startAudioCaptureStream(void* audioCaptureContext, int arFlags);
void stopAudioCaptureStream(void);
// #endif

int initializeInputStream(void);
void destroyInputStream(void);
int startInputStream(void);
int stopInputStream(void);
