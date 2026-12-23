#pragma once

#include <WS2tcpip.h>
#include <Windows.h>
#include <stdint.h>
#include <mutex>
#include <string>

#include "inject-engines.h"

/** here comes the main socket logic class **/

typedef enum {
	MSCK_INITIALIZING = 0,
	MSCK_TLS_HANDSHAKE,
	MSCK_IRC_IDENTIFIED,
	MSCK_NOT_IRC
} MIRC_SOCKET_STATE;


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
	size_t m_unknownLines; // lines so far that are not commands
	std::string m_undecided; // the incomplete line or proxy request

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
	std::string ProcessOutgoingLine(const std::string& a_line);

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
	void OnPassedThrough(char a_last);

	std::string GetSendBuffer();
	bool HasReceivedLine() const;
	std::string ReadFromRecvBuffer(size_t a_max);

	std::string GetStats() const;
};
