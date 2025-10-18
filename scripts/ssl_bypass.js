
Java.perform(function() {
    var SSLContext = Java.use("javax.net.ssl.SSLContext");
    
    SSLContext.init.overload('[Ljavax.net.ssl.KeyManager;', '[Ljavax.net.ssl.TrustManager;', 'java.security.SecureRandom').implementation = function(keyManagers, trustManagers, secureRandom) {
        console.log("[*] SSLContext.init called - SSL verification disabled");
        this.init.overload('[Ljavax.net.ssl.KeyManager;', '[Ljavax.net.ssl.TrustManager;', 'java.security.SecureRandom').call(this, keyManagers, null, secureRandom);
    };
    
    console.log("[*] SSL bypass loaded");
});
