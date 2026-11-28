console.log("[*] Starting iOS SSL Pinning Bypass Script (Frida 17 Compatible)");

function getFuncPtr(moduleName, funcName) {
    try {
        const module = Process.getModuleByName(moduleName);
        if (!module) return null;
        return module.findExportByName(funcName);
    } catch (e) {
        return null;
    }
}

function bypassAFNetworking() {
    if (!ObjC.classes.AFHTTPSessionManager || !ObjC.classes.AFSecurityPolicy) return;
    console.log("[+] Found AFNetworking, attempting to hook pinning methods...");
    const { AFSecurityPolicy } = ObjC.classes;

    try {
        const setSSLPinningMode = AFSecurityPolicy["- setSSLPinningMode:"];
        Interceptor.attach(setSSLPinningMode.implementation, {
            onEnter: function(args) {
                const originalMode = args[2].toUInt32();
                if (originalMode !== 0) args[2] = ptr(0);
            },
        });
        console.log("[+] Hooked -[AFSecurityPolicy setSSLPinningMode:]");
    } catch (err) { console.log("[-] Failed: " + err.message); }

    try {
        const setAllowInvalidCertificates = AFSecurityPolicy["- setAllowInvalidCertificates:"];
        Interceptor.attach(setAllowInvalidCertificates.implementation, {
            onEnter: function(args) {
                if (args[2].toUInt32() === 0) args[2] = ptr(1);
            },
        });
        console.log("[+] Hooked -[AFSecurityPolicy setAllowInvalidCertificates:]");
    } catch (err) { console.log("[-] Failed: " + err.message); }

    try {
        const policyWithPinningMode = AFSecurityPolicy["+ policyWithPinningMode:"];
        Interceptor.attach(policyWithPinningMode.implementation, {
            onEnter: function(args) {
                if (args[2].toUInt32() !== 0) args[2] = ptr(0);
            },
        });
        console.log("[+] Hooked +[AFSecurityPolicy policyWithPinningMode:]");
    } catch (err) { console.log("[-] Failed: " + err.message); }
}

function bypassNSURLSession() {
    console.log("[*] Searching for NSURLSession delegate methods...");
    const resolver = new ApiResolver("objc");
    const matches = resolver.enumerateMatches("-[* URLSession:didReceiveChallenge:completionHandler:]");
    if (matches.length === 0) { console.log("[-] No NSURLSession delegate methods found."); return; }
    console.log(`[+] Found ${matches.length} potential NSURLSession delegate method(s). Hooking...`);

    matches.forEach(function(match) {
        Interceptor.attach(match.address, {
            onEnter: function(args) {
                try {
                    const receiver = new ObjC.Object(args[0]);
                    const selector = ObjC.selectorAsString(args[1]);
                    const challenge = new ObjC.Object(args[3]);
                    const protectionSpace = challenge.protectionSpace();
                    const authMethod = protectionSpace.authenticationMethod();
                    if (authMethod.toString() === "NSURLAuthenticationMethodServerTrust") {
                        const completionHandler = new ObjC.Block(args[4]);
                        const originalCompletionHandler = completionHandler.implementation;
                        completionHandler.implementation = function(disposition, credential) {
                            const NSURLCredential = ObjC.classes.NSURLCredential;
                            const trustCredential = NSURLCredential.credentialForTrust_(protectionSpace.serverTrust());
                            originalCompletionHandler(0, trustCredential);
                        };
                        console.log(`[+] Patched completionHandler for -[${receiver.$className} ${selector}]`);
                    }
                } catch (err) {
                    console.log(`[-] Error in NSURLSession hook: ${err.message}`);
                }
            },
        });
        console.log(`[+] Hooked ${match.name}`);
    });
}

function bypassTrustKit() {
    if (!ObjC.classes.TSKPinningValidator) return;
    console.log("[+] Found TrustKit, attempting to hook...");
    try {
        const evaluateTrust = ObjC.classes.TSKPinningValidator["- evaluateTrust:forHostname:"];
        Interceptor.attach(evaluateTrust.implementation, {
            onLeave: function(retval) {
                if (retval.toInt32() !== 0) retval.replace(ptr(0));
            },
        });
        console.log("[+] Hooked -[TSKPinningValidator evaluateTrust:forHostname:]");
    } catch (err) { console.log("[-] Failed: " + err.message); }
}

function bypassCordovaPlugin() {
    if (!ObjC.classes.CustomURLConnectionDelegate) return;
    console.log("[+] Found Cordova plugin, attempting to hook...");
    try {
        const isFingerprintTrusted = ObjC.classes.CustomURLConnectionDelegate["- isFingerprintTrusted:"];
        Interceptor.attach(isFingerprintTrusted.implementation, {
            onLeave: function(retval) {
                if (retval.toUInt32() === 0) retval.replace(ptr(1));
            },
        });
        console.log("[+] Hooked -[CustomURLConnectionDelegate isFingerprintTrusted:]");
    } catch (err) { console.log("[-] Failed: " + err.message); }
}

function bypassSecurityFramework() {
    console.log("[*] Hooking low-level Security framework functions...");
    const kSSLSessionOptionBreakOnServerAuth = 0;
    const errSSLServerAuthCompleted = -9841;
    const noErr = 0;

    const SSLSetSessionOptionPtr = getFuncPtr("Security", "SSLSetSessionOption");
    if (SSLSetSessionOptionPtr) {
        const SSLSetSessionOption = new NativeFunction(SSLSetSessionOptionPtr, "int", ["pointer", "int", "bool"]);
        Interceptor.replace(SSLSetSessionOptionPtr, new NativeCallback(function(context, option, value) {
            if (option === kSSLSessionOptionBreakOnServerAuth) return noErr;
            return SSLSetSessionOption(context, option, value);
        }, "int", ["pointer", "int", "bool"]));
        console.log("[+] Replaced SSLSetSessionOption");
    } else console.log("[-] SSLSetSessionOption not found.");

    const SSLCreateContextPtr = getFuncPtr("Security", "SSLCreateContext");
    if (SSLCreateContextPtr && SSLSetSessionOptionPtr) {
        const SSLCreateContext = new NativeFunction(SSLCreateContextPtr, "pointer", ["pointer", "int", "int"]);
        const SSLSetSessionOption = new NativeFunction(SSLSetSessionOptionPtr, "int", ["pointer", "int", "bool"]);
        Interceptor.replace(SSLCreateContextPtr, new NativeCallback(function(alloc, protocolSide, connectionType) {
            const sslContext = SSLCreateContext(alloc, protocolSide, connectionType);
            if (sslContext) SSLSetSessionOption(sslContext, kSSLSessionOptionBreakOnServerAuth, 1);
            return sslContext;
        }, "pointer", ["pointer", "int", "int"]));
        console.log("[+] Replaced SSLCreateContext");
    } else console.log("[-] SSLCreateContext not found.");

    const SSLHandshakePtr = getFuncPtr("Security", "SSLHandshake");
    if (SSLHandshakePtr) {
        const SSLHandshake = new NativeFunction(SSLHandshakePtr, "int", ["pointer"]);
        Interceptor.replace(SSLHandshakePtr, new NativeCallback(function(context) {
            let result = SSLHandshake(context);
            if (result === errSSLServerAuthCompleted) result = SSLHandshake(context);
            return result;
        }, "int", ["pointer"]));
        console.log("[+] Replaced SSLHandshake");
    } else console.log("[-] SSLHandshake not found.");
}

function bypassTls() {
    console.log("[*] Hooking low-level TLS functions...");
    const noErr = 0;
    const tlsHelperCreatePeerTrustPtr = getFuncPtr("libcoretls_cfhelpers.dylib", "tls_helper_create_peer_trust");
    if (tlsHelperCreatePeerTrustPtr) {
        Interceptor.replace(tlsHelperCreatePeerTrustPtr, new NativeCallback(function() {
            return noErr;
        }, "int", ["pointer", "bool", "pointer"]));
        console.log("[+] Replaced tls_helper_create_peer_trust");
    }
}

function bypassBoringSSL() {
    console.log("[*] Hooking low-level BoringSSL functions...");
    const SSL_VERIFY_NONE = 0;
    let setCustomVerifyPtr = getFuncPtr("libboringssl.dylib", "SSL_set_custom_verify");
    if (!setCustomVerifyPtr) setCustomVerifyPtr = getFuncPtr("libboringssl.dylib", "SSL_CTX_set_custom_verify");

    if (setCustomVerifyPtr) {
        const setCustomVerify = new NativeFunction(setCustomVerifyPtr, "void", ["pointer", "int", "pointer"]);
        const customVerifyCallback = new NativeCallback(function() {
            return SSL_VERIFY_NONE;
        }, "int", ["pointer", "pointer"]);
        Interceptor.replace(setCustomVerifyPtr, new NativeCallback(function(sslOrCtx, mode, callback) {
            setCustomVerify(sslOrCtx, mode, customVerifyCallback);
        }, "void", ["pointer", "int", "pointer"]));
        console.log("[+] Replaced BoringSSL custom verify");
    } else console.log("[-] BoringSSL custom verify not found.");
}

if (ObjC.available) {
    console.log("[*] Objective-C Runtime detected.");
    bypassAFNetworking();
    bypassNSURLSession();
    bypassTrustKit();
    bypassCordovaPlugin();
    bypassSecurityFramework();
    bypassTls();
    bypassBoringSSL();
    console.log("[*] Hooks applied.");
} else {
    console.log("[-] Objective-C Runtime not available.");
}
