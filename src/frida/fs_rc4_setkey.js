// Copyright (c) 2026 AngelToms
// SPDX-License-Identifier: Apache-2.0

// Author:AngelToms
// 运行正常的脚本：调用设置rc4的逻辑
// frida -H localhost:1234 -F -l .\fs_rc4_setkey.js
'use strict';
const TARGET_MODULE = "libjiagu.so";
const TARGET_OFFSET = 0xEDC8;

let hooked = false;
let timer = null;

function hook_rc4_setkey(module) {

    if (hooked) return;

    const target = module.base.add(TARGET_OFFSET);
	

    console.log("[+] Module: " + module.path);
    console.log("[+] Base: " + module.base);
    console.log("[+] Target: " + target);

    Interceptor.attach(target, {

        onEnter: function (args) {

            console.log("[+] rc4_setkey called");
			
			console.log("key = " + args[0]);
			console.log("keylen = " + args[1]);
			console.log("sbox = " + args[2]);

			console.log("===key===============================================");
			console.log(hexdump(args[0], {
                offset: 0,
                length: 0x10,
                header: true,
                ansi: true
            }));
			console.log("===key===============================================");

        },

        onLeave: function (retval) {
			
        }
    });

    hooked = true;
    clearInterval(timer);

    console.log("[+] Hook installed");
}

function find_module() {

    if (hooked) return;

    const modules = Process.enumerateModules();

    for (const module of modules) {

        if (module.name === TARGET_MODULE) {
            hook_rc4_setkey(module);
            return;
        }
    }
}

setImmediate(function () {

    console.log("[+] Script started");

    find_module();

    if (!hooked) {

        console.log("[+] Waiting for libjiagu.so");

        timer = setInterval(find_module, 1);
    }
});
