#pragma once

#include <WS2tcpip.h>
#include <Windows.h>
#include <stdint.h>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

#include "inject-engines.h"

/** here comes the main socket logic class **/

typedef enum {
	MSCK_INITIALIZING = 0,
	MSCK_TLS_HANDSHAKE,
	MSCK_IRC_IDENTIFIED,
	MSCK_NOT_IRC,
	MSCK_WEBSOCKET // IRC over WebSocket
} MIRC_SOCKET_STATE;


// Splits one direction of a WebSocket connection (RFC 6455) into complete messages.
class CWebSocketReader
{
public:
	struct Message
	{
		std::string raw; // all of its frames as they were sent
		std::string text; // without the mask
		bool control;
	};

	// Adds the messages that a_data completes. Returns false for anything that is not WebSocket.
	bool Read(const char* a_data, size_t a_len, std::vector<Message>& ar_messages);

private:
	std::string m_buffer; // the incomplete frame
	Message m_message{}; // the frames so far of a message in several frames
};


class CSocketInfo
{
protected:
	SOCKET m_socket;
	PInjectEngines m_engines;
	MIRC_SOCKET_STATE m_state;

	bool m_ssl;
	bool m_usedSTARTTLS;

	// for the detection of IRC:
	bool m_firstLine; // no complete line was sent yet
	bool m_longLine; // the start of the current line was too long to keep
	bool m_registering; // the last lines were an IRC registration
	bool m_socks5; // the SOCKS5 greeting was sent, the last request was not
	bool m_midLine; // mIRC received the start of a line that is not complete
	bool m_skipLine; // the current line from the server is too long and is not passed on
	bool m_skipReported;
	size_t m_unknownLines; // lines so far that are not commands
	std::string m_undecided; // the incomplete line or proxy request

	// for WebSocket connections:
	CWebSocketReader m_webSocketSent;
	std::optional<CWebSocketReader> m_webSocketReceived{ std::in_place }; // empty if the server sent something else
	std::string m_webSocketAnswer; // the header of the server's answer, until it is complete
	bool m_webSocketOpen; // the server's answer is complete
	bool m_webSocketBroken; // some data was not WebSocket, so nothing more is sent

	// for stats only:
	size_t m_linesSent;
	size_t m_linesReceived;
	size_t m_linesEncrypted;
	size_t m_linesDecrypted;

	std::mutex m_opLock;

	/** the following buffer variables only activate when the connection
	has been determined to be an IRC connection! **/

	// for unencrypted data, ready to be fetched from outside:
	std::string m_sendBuffer;
	std::string m_receivedBuffer;

	// for incomplete lines:
	std::string m_sendingBuffer;
	std::string m_receivingBuffer;

	// used internally:
	void Identify(const char* a_data, size_t a_len);
	std::string ProcessOutgoingCommand(const std::string& a_command);
	std::string ProcessOutgoingLine(const std::string& a_line);
	bool IsUnchangedByEngines(const std::string& a_text);
	void OnSendingWebSocket(const char* a_data, size_t a_len);
	void OnReceivingWebSocket(const char* a_data, size_t a_len);

public:
	CSocketInfo(SOCKET s, const PInjectEngines& engines);
	virtual ~CSocketInfo();

	MIRC_SOCKET_STATE GetState() const { return m_state; }
	bool IsSSL() const { return m_ssl; }

	// using a locking mechanism for some crashes that were happening on connections
	// that tried to reconnect a lot, although usually all calls to one socket originate
	// from the same thread.
	void Lock() { m_opLock.lock(); }
	void Unlock() { m_opLock.unlock(); }

	// use this for completely unexpected cases:
	void Discard();

	// handshake completition must be detected via external means,
	// then reported with this method:
	void OnSSLHandshakeComplete();

	/**
	* @return Modified data placed in m_sendBuffer yes/no
	**/
	bool OnSending(bool a_ssl, const char* a_data, size_t a_len);
	void OnReceiving(bool a_ssl, const char* a_data, size_t a_len);
	void OnPassedThrough(const char* a_data, size_t a_len);

	std::string GetSendBuffer();
	bool HasReceivedLine() const;
	std::string ReadFromRecvBuffer(size_t a_max);

	std::string GetStats() const;
};
