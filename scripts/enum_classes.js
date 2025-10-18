
Java.perform(function() {
    Java.enumerateLoadedClasses({
        onMatch: function(className) {
            console.log("[*] Found class: " + className);
        },
        onComplete: function() {
            console.log("[*] Class enumeration complete");
        }
    });
});
