// Copyright (c) 2026 AngelToms
// SPDX-License-Identifier: Apache-2.0

// Author:AngelToms
// 运行正常的脚本：调用rc4解密逻辑
// frida -H localhost:1234 -F -l .\fs_rc4.js
'use strict';
const TARGET_MODULE = "libjiagu.so";
const TARGET_OFFSET = 0xEE74;
let rc4_enc_data_addr = 0;

let hooked = false;
let timer = null;

function hook_rc4(module) {

    if (hooked) return;

    const target = module.base.add(TARGET_OFFSET);
	

    console.log("[+] Module: " + module.path);
    console.log("[+] Base: " + module.base);
    console.log("[+] Target: " + target);

	Interceptor.attach(target, {
		onEnter: function (args) {
			console.log("[+] hook_rc4 called");
			
			console.log("data = " + args[0]);
			console.log("datalen = " + args[1]);
			console.log("sbox = " + args[2]);
			console.log("===before rc4===============================================");
			console.log(hexdump(args[0], {
			  offset: 0,// 相对偏移
			  length: 0x20,//dump 的大小
			  header: true,
			  ansi: true
			}));
			
			rc4_enc_data_addr = args[0];

		},
		
		onLeave: function (ret) {
			console.log("===after rc4================================================");
			console.log(hexdump(rc4_enc_data_addr, {
			  offset: 0,// 相对偏移
			  length: 0x20,//dump 的大小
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
            hook_rc4(module);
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
