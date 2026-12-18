// Copyright (c) 2026 AngelToms
// SPDX-License-Identifier: Apache-2.0

// Author:AngelToms
// 运行正常的脚本：获取key的逻辑
// frida -H localhost:1234 -F -l .\fs_getkey.js
'use strict';


const TARGET_MODULE = "libjiagu.so";
//const TARGET_OFFSET = 0xf6d0;

const TARGET_OFFSET = 0xfcd8;

let hooked = false;
let timer = null;
let key_out = 0;

function hook_getkey(module) {

    if (hooked) return;

    const target = module.base.add(TARGET_OFFSET);
	
    console.log("[+] Module: " + module.path);
    console.log("[+] Base: " + module.base);
    console.log("[+] Target: " + target);

    Interceptor.attach(target, {

        onEnter: function (args) {

            console.log("[+] hook_getkey called");
			
			/*
			var p0 = args[0].readPointer();          // [args + 0x0]
			var p1 = args[0].add(0x4).readPointer(); // [args + 0x4]
			var p2 = args[0].add(0x8).readPointer(); // [args + 0x8]*/
			
			/*
			console.log("key_in = " + p1);
			console.log("ken_len = " + p2);*/
			
			key_out = args[0];
			console.log("key_out = " + key_out);
			
			console.log("===============================================");
			console.log(hexdump(args[0], {
                offset: 0,
                length: 0x3c,
                header: true,
                ansi: true
            }));
			
        },

        onLeave: function (retval) {
			
			console.log("====key========================================");
			var key_len = key_out.add(0x4).readUInt();
			console.log("key_len = " + key_len);
			var key = key_out.add(0x10).readPointer();
			console.log(hexdump(key, {
                offset: 0,
                length: key_len,
                header: true,
                ansi: true
            }));
			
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
            hook_getkey(module);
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
