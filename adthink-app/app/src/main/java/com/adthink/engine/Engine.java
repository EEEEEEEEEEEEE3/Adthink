package com.adthink.engine;

/**
 * JNI bridge to the native Adthink engine (Rust, libadthink.so).
 *
 * <p>Method names and signatures must match the exported JNI symbols in
 * {@code adthink-engine/src/jni.rs}.</p>
 */
public final class Engine {
    static {
        System.loadLibrary("adthink");
    }

    private Engine() {
    }

    /** Kept for compatibility with the old gomobile loader; does nothing. */
    public static void touch() {
    }

    public static native void start(long fd, long mtu, String dnsAddr) throws Exception;

    public static native void startFullTunnel(long fd, long mtu, String dnsAddr) throws Exception;

    public static native void stop();

    public static native void setUpstreams(String urlsCsv, String mode, long timeoutMs,
                                           boolean preferIpv6, boolean insecure) throws Exception;

    public static native void setQos(boolean cacheEnabled, long cacheEntries, long minTtlSec,
                                     long maxTtlSec, String bootstrapCsv,
                                     boolean staleOnError) throws Exception;

    public static native long setRules(String blockRules, String allowRules);

    public static native String statsJson();

    public static native String queryLogJson(long limit);

    public static native void clearQueryLog();

    public static native boolean running();

    public static native String version();

    /** Event and error log from the native engine (for Settings -> Error logs). */
    public static native String diagLog();
}
