// SPDX-License-Identifier: MIT AND GPL-3.0-or-later

package io.github.muntashirakon.AppManager.server.common;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import java.io.Closeable;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Objects;

/**
 * <code>DataTransmission</code> class handles the data sent and received by server or client.
 */
// Copyright 2017 Zheng Li
public final class DataTransmission implements Closeable {
    private static final int MAX_MESSAGE_SIZE = 16 * 1024 * 1024;
    /**
     * Protocol version. Specification: <code>protocol-version,token</code>
     */
    public static final String PROTOCOL_VERSION = "1.3.0";

    public enum Role {
        Server,
        Client
    }

    @NonNull
    private final DataOutputStream mOutputStream;
    @NonNull
    private final DataInputStream mInputStream;
    private final boolean mAsync;

    @Nullable
    private OnReceiveCallback mOnReceiveCallback;
    private boolean mRunning = true;

    public DataTransmission(@NonNull OutputStream outputStream, @NonNull InputStream inputStream,
                            @Nullable OnReceiveCallback onReceiveCallback, boolean async) {
        mOutputStream = new DataOutputStream(outputStream);
        mInputStream = new DataInputStream(inputStream);
        mOnReceiveCallback = onReceiveCallback;
        mAsync = async;
    }

    /**
     * Create a new asynchronous data transfer object with receiver callback
     *
     * @param outputStream      Stream where new messages will be written
     * @param inputStream       Stream where new messages will be read from
     * @param onReceiveCallback The callback object whose method is called after receiving new messages
     */
    public DataTransmission(@NonNull OutputStream outputStream, @NonNull InputStream inputStream,
                            @Nullable OnReceiveCallback onReceiveCallback) {
        this(outputStream, inputStream, onReceiveCallback, true);
    }

    /**
     * Create a new asynchronous data transfer object
     *
     * @param outputStream Stream where new messages will be written
     * @param inputStream  Stream where new messages will be read from
     */
    public DataTransmission(@NonNull OutputStream outputStream, @NonNull InputStream inputStream) {
        this(outputStream, inputStream, true);
    }

    /**
     * Create a new data transfer object
     *
     * @param outputStream Stream where new messages will be written
     * @param inputStream  Stream where new messages will be read from
     * @param async        Whether the transfer should be asynchronous or synchronous
     */
    public DataTransmission(@NonNull OutputStream outputStream, @NonNull InputStream inputStream, boolean async) {
        this(outputStream, inputStream, null, async);
    }

    /**
     * Set custom callback for receiving message.
     *
     * @param onReceiveCallback Callback that wants to receive message.
     */
    public void setOnReceiveCallback(@Nullable OnReceiveCallback onReceiveCallback) {
        mOnReceiveCallback = onReceiveCallback;
    }

    /**
     * Send text message
     *
     * @param text Text to be sent
     * @throws IOException When it fails to send the message
     * @see #sendMessage(byte[])
     * @see #sendAndReceiveMessage(byte[])
     */
    public void sendMessage(@Nullable String text) throws IOException {
        if (text != null) {
            sendMessage(text.getBytes());
        }
    }

    /**
     * Send message as bytes
     *
     * @param messageBytes Bytes to be sent
     * @throws IOException When it fails to send the message
     * @see #sendMessage(String)
     * @see #sendAndReceiveMessage(byte[])
     */
    public void sendMessage(@Nullable byte[] messageBytes) throws IOException {
        if (messageBytes != null) {
            if (messageBytes.length > MAX_MESSAGE_SIZE) {
                throw new IOException("Message is too large: " + messageBytes.length);
            }
            mOutputStream.writeInt(messageBytes.length);
            mOutputStream.write(messageBytes);
            mOutputStream.flush();
        }
    }

    /**
     * Read response as bytes after sending a message
     *
     * @return The bytes to be read
     * @throws IOException When it fails to read the message
     */
    @NonNull
    private byte[] readMessage() throws IOException {
        int len = mInputStream.readInt();
        if (len < 0 || len > MAX_MESSAGE_SIZE) {
            throw new IOException("Invalid message length: " + len);
        }
        byte[] bytes = new byte[len];
        mInputStream.readFully(bytes, 0, len);
        return bytes;
    }

    /**
     * Send and receive messages at the same time (half-duplex)
     *
     * @param messageBytes Bytes to be sent
     * @return Bytes to be read
     * @throws IOException When it fails to send or read the message
     * @see #sendMessage(String)
     * @see #sendMessage(byte[])
     */
    @NonNull
    public synchronized byte[] sendAndReceiveMessage(@NonNull byte[] messageBytes) throws IOException {
        sendMessage(messageBytes);
        return readMessage();
    }

    /**
     * Handshake: HMAC-based mutual challenge-response authentication
     *
     * @param token Token supplied by server or client
     * @param role  Whether the supplied token is from server or client
     * @throws IOException              When it fails to verify the token or calculate HMAC
     * @throws ProtocolVersionException When the {@link #PROTOCOL_VERSION} mismatch occurs
     */
    public void shakeHands(@NonNull String token, Role role) throws IOException {
        Objects.requireNonNull(token);
        // Mutual authentication. The server never sends anything derived from the token until the
        // client has proven that it knows the token, so a remote party cannot harvest material for
        // an offline guess of the token.
        //   C -> S: version, Nonce_C
        //   S -> C: Nonce_S
        //   C -> S: HMAC(token, "C" | Nonce_C | Nonce_S)
        //   S -> C: HMAC(token, "S" | Nonce_C | Nonce_S)   (only if the client proof is valid)
        if (role == Role.Client) {
            sendMessage(PROTOCOL_VERSION.getBytes(StandardCharsets.UTF_8));
            byte[] nonceC = AuthUtils.generateNonce();
            sendMessage(nonceC);
            byte[] nonceS = readMessage();
            if (nonceS.length != 32) {
                throw new IOException("Unauthorized server: invalid challenge.");
            }
            sendMessage(AuthUtils.calculateHmac(token, concat((byte) 'C', nonceC, nonceS)));
            byte[] serverHmac;
            try {
                serverHmac = readMessage();
            } catch (IOException e) {
                // The server closes the connection without a proof if our proof was rejected
                throw new IOException("Unauthorized server: no proof received (wrong token?).", e);
            }
            byte[] expected = AuthUtils.calculateHmac(token, concat((byte) 'S', nonceC, nonceS));
            if (!MessageDigest.isEqual(serverHmac, expected)) {
                FLog.log("DataTransmission#shakeHands: Rogue server detected! Connection dropped.");
                throw new IOException("Unauthorized server: HMAC mismatch.");
            }
        } else if (role == Role.Server) {
            String clientProtocol = new String(readMessage(), StandardCharsets.UTF_8);
            if (!PROTOCOL_VERSION.equals(clientProtocol)) {
                throw new ProtocolVersionException("Client protocol version: " + clientProtocol + ", " +
                        "Server protocol version: " + PROTOCOL_VERSION);
            }
            byte[] nonceC = readMessage();
            if (nonceC.length != 32) {
                throw new IOException("Unauthorized client: invalid challenge.");
            }
            byte[] nonceS = AuthUtils.generateNonce();
            sendMessage(nonceS);
            byte[] clientHmac = readMessage();
            byte[] expected = AuthUtils.calculateHmac(token, concat((byte) 'C', nonceC, nonceS));
            if (!MessageDigest.isEqual(clientHmac, expected)) {
                FLog.log("DataTransmission#shakeHands: Authentication failed.");
                throw new IOException("Unauthorized client: HMAC mismatch.");
            }
            sendMessage(AuthUtils.calculateHmac(token, concat((byte) 'S', nonceC, nonceS)));
            FLog.log("DataTransmission#shakeHands: Authentication successful.");
        }
    }

    @NonNull
    private static byte[] concat(byte label, @NonNull byte[] a, @NonNull byte[] b) {
        byte[] out = new byte[1 + a.length + b.length];
        out[0] = label;
        System.arraycopy(a, 0, out, 1, a.length);
        System.arraycopy(b, 0, out, 1 + a.length, b.length);
        return out;
    }

    /**
     * Handle for messages received. For asynchronous operations or when the socket is not active,
     * nothing is done. But when server is running {@link #onReceiveMessage(byte[])} is called.
     *
     * @throws IOException When it fails to read the message received
     */
    public void handleReceive() throws IOException {
        if (!mAsync) return;
        while (mRunning) {
            onReceiveMessage(readMessage());
        }
    }

    /**
     * Calls the callback function {@link OnReceiveCallback#onMessage(byte[])}.
     *
     * @param bytes Bytes that was received earlier
     */
    private void onReceiveMessage(@NonNull byte[] bytes) {
        if (mOnReceiveCallback != null) {
            mOnReceiveCallback.onMessage(bytes);
        }
    }

    /**
     * Stop data transmission, called when socket connection is being closed
     */
    @Override
    public void close() {
        mRunning = false;
        try {
            mOutputStream.close();
        } catch (IOException e) {
            e.printStackTrace();
        }
        try {
            mInputStream.close();
        } catch (IOException e) {
            e.printStackTrace();
        }
    }

    /**
     * The callback that executes when a new message is received
     */
    public interface OnReceiveCallback {
        /**
         * Implement this method to handle the received message
         *
         * @param bytes The message that was received
         */
        void onMessage(@NonNull byte[] bytes);
    }

    /**
     * Indicates that a protocol version mismatch has been occurred
     */
    public static class ProtocolVersionException extends IOException {
        public ProtocolVersionException(String message) {
            super(message);
        }
    }
}
