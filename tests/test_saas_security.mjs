import test from "node:test";
import assert from "node:assert/strict";
import {normalizeEvent} from "../cloudflare/saas-security.mjs";
test("accepts only structured, allowlisted endpoint telemetry",()=>{
 const e=normalizeEvent({id:"event-1",source:"suricata",kind:"alert",severity:"high",observed:1700000000,summary:"ET test",payload:"private"});
 assert.equal(e.source,"suricata");assert.equal(e.kind,"alert");assert.equal(e.payload,undefined);
 assert.throws(()=>normalizeEvent({...e,source:"unknown"}));
 assert.throws(()=>normalizeEvent({...e,severity:"unknown"}));
 assert.throws(()=>normalizeEvent({...e,id:""}));
});
test("monitoring measurements are validated",()=>{
 const e=normalizeEvent({id:"p1",source:"monitor",kind:"http",severity:"info",observed:1700000000,summary:"HTTP",statusCode:200,latencyMs:20});
 assert.equal(e.statusCode,200);assert.equal(e.latencyMs,20);
 assert.throws(()=>normalizeEvent({...e,statusCode:999}));
 assert.throws(()=>normalizeEvent({...e,latencyMs:-1}));
});
