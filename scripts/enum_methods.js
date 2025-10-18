
Java.perform(function() {
    var targetClass = "com.example.TargetClass";
    var hook = Java.use(targetClass);
    
    console.log("[*] Methods in " + targetClass + ":");
    var methods = hook.class.getDeclaredMethods();
    for (var i = 0; i < methods.length; i++) {
        console.log("    " + methods[i].toString());
    }
});
