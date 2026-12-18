-- CASP/1 (Decentralized Cartographer) Wireshark Lua Dissector
-- Load: Wireshark -X lua_script:casp_dissector.lua -r file.pcap, or copy into the Personal Lua Plugins folder
local casp = Proto("casp", "CASP/1 Decentralized Cartographer Protocol")

local msg_types = {
    [1] = "INIT",
    [2] = "INIT_ACK",
    [3] = "PEER_HEARTBEAT",
    [4] = "HEARTBEAT_ACK",
    [5] = "CHUNK_BITMAP",
    [6] = "CHUNK_REQ",
    [7] = "CHUNK_DATA",
    [8] = "MAP_COMPLETE",
    [9] = "ERROR",
    [10] = "DATA",
    [11] = "ACK",
}

local f_magic = ProtoField.uint16("casp.magic", "Protocol ID", base.HEX)
local f_version = ProtoField.uint8("casp.version", "Version", base.DEC)
local f_type = ProtoField.uint8("casp.type", "Message Type", base.DEC, msg_types)
local f_seq = ProtoField.uint16("casp.seq", "Sequence Number", base.DEC)
local f_peer_id = ProtoField.uint16("casp.peer_id", "Peer ID", base.DEC)
local f_length = ProtoField.uint16("casp.length", "Payload Length", base.DEC)

local f_listen_port = ProtoField.uint32("casp.listen_port", "Listening Port", base.DEC)
local f_map_id = ProtoField.uint32("casp.map_id", "Map ID", base.DEC)
local f_assigned_id = ProtoField.uint16("casp.assigned_id", "Assigned Peer ID", base.DEC)
local f_peer_count = ProtoField.uint16("casp.peer_count", "Peer Count", base.DEC)
local f_entry_id = ProtoField.uint16("casp.entry_id", "Entry Peer ID", base.DEC)
local f_entry_ip = ProtoField.ipv4("casp.entry_ip", "Entry IPv4")
local f_entry_port = ProtoField.uint16("casp.entry_port", "Entry Port", base.DEC)
local f_token = ProtoField.bytes("casp.token", "Heartbeat Token")
local f_bitmap_gen = ProtoField.uint16("casp.bitmap_gen", "Bitmap Generation", base.DEC)
local f_bitmap = ProtoField.bytes("casp.bitmap", "Chunk Bitmap (32B)")
local f_tile_index = ProtoField.uint16("casp.tile_index", "Tile Index", base.DEC)
local f_tile_digest = ProtoField.bytes("casp.tile_digest", "Tile SHA-256 Digest")
local f_tile_data = ProtoField.bytes("casp.tile_data", "Tile Data (16B)")
local f_manifest = ProtoField.bytes("casp.manifest", "Manifest SHA-256 Digest")
local f_payload = ProtoField.bytes("casp.payload", "Payload")

casp.fields = {
    f_magic, f_version, f_type, f_seq, f_peer_id, f_length,
    f_listen_port, f_map_id, f_assigned_id, f_peer_count,
    f_entry_id, f_entry_ip, f_entry_port, f_token,
    f_bitmap_gen, f_bitmap, f_tile_index, f_tile_digest,
    f_tile_data, f_manifest, f_payload
}

function casp.dissector(buf, pinfo, tree)
    local total_len = buf:len()
    if total_len < 10 then return 0 end

    local magic = buf(0, 2):uint()
    local ver = buf(2, 1):uint()
    local mtype = buf(3, 1):uint()
    local seq = buf(4, 2):uint()
    local pid = buf(6, 2):uint()
    local plen = buf(8, 2):uint()

    if magic ~= 0xCA51 or ver ~= 1 or total_len ~= (10 + plen) then
        return 0
    end

    pinfo.cols.protocol = "CASP"
    local mname = msg_types[mtype] or ("UNKNOWN(" .. tostring(mtype) .. ")")

    local subtree = tree:add(casp, buf(), "CASP/1 Protocol (" .. mname .. ")")
    subtree:add(f_magic, buf(0, 2))
    subtree:add(f_version, buf(2, 1))
    subtree:add(f_type, buf(3, 1))
    subtree:add(f_seq, buf(4, 2))
    subtree:add(f_peer_id, buf(6, 2))
    subtree:add(f_length, buf(8, 2))

    local info_text = string.format("%s Seq=%d Peer=%d", mname, seq, pid)

    if plen > 0 then
        local pbuf = buf(10, plen)
        if mtype == 1 and plen == 8 then
            local port = pbuf(0, 4):uint()
            local mid = pbuf(4, 4):uint()
            subtree:add(f_listen_port, pbuf(0, 4))
            subtree:add(f_map_id, pbuf(4, 4))
            info_text = string.format("INIT Port=%d Map=%d", port, mid)
        elseif mtype == 2 and plen >= 4 then
            local assigned = pbuf(0, 2):uint()
            local count = pbuf(2, 2):uint()
            subtree:add(f_assigned_id, pbuf(0, 2))
            subtree:add(f_peer_count, pbuf(2, 2))
            local offset = 4
            for i = 1, count do
                if offset + 8 <= plen then
                    local etree = subtree:add(casp, pbuf(offset, 8), string.format("Peer Entry %d", i))
                    etree:add(f_entry_id, pbuf(offset, 2))
                    etree:add(f_entry_ip, pbuf(offset + 2, 4))
                    etree:add(f_entry_port, pbuf(offset + 6, 2))
                    offset = offset + 8
                end
            end
            info_text = string.format("INIT_ACK AssignedID=%d Peers=%d", assigned, count)
        elseif (mtype == 3 or mtype == 4) and plen == 8 then
            subtree:add(f_token, pbuf(0, 8))
            info_text = string.format("%s Seq=%d Peer=%d", mname, seq, pid)
        elseif mtype == 5 and plen == 34 then
            local gen = pbuf(0, 2):uint()
            subtree:add(f_bitmap_gen, pbuf(0, 2))
            subtree:add(f_bitmap, pbuf(2, 32))
            info_text = string.format("CHUNK_BITMAP Peer=%d Gen=%d/256", pid, gen)
        elseif mtype == 6 and plen == 34 then
            local idx = pbuf(0, 2):uint()
            subtree:add(f_tile_index, pbuf(0, 2))
            subtree:add(f_tile_digest, pbuf(2, 32))
            info_text = string.format("CHUNK_REQ Peer=%d Tile=%d", pid, idx)
        elseif mtype == 7 and plen == 50 then
            local idx = pbuf(0, 2):uint()
            subtree:add(f_tile_index, pbuf(0, 2))
            subtree:add(f_tile_digest, pbuf(2, 32))
            subtree:add(f_tile_data, pbuf(34, 16))
            info_text = string.format("CHUNK_DATA From=%d Tile=%d (16B)", pid, idx)
        elseif mtype == 8 and plen == 32 then
            subtree:add(f_manifest, pbuf(0, 32))
            info_text = string.format("MAP_COMPLETE Peer=%d", pid)
        elseif mtype == 11 and plen == 32 then
            subtree:add(f_manifest, pbuf(0, 32))
            info_text = "ACK (Manifest Verified)"
        else
            subtree:add(f_payload, pbuf)
        end
    end

    pinfo.cols.info = info_text
    return total_len
end

local function heur_casp(buf, pinfo, tree)
    if buf:len() < 10 then return false end
    if buf(0, 2):uint() ~= 0xCA51 or buf(2, 1):uint() ~= 1 then return false end
    local plen = buf(8, 2):uint()
    if buf:len() ~= (10 + plen) then return false end
    casp.dissector(buf, pinfo, tree)
    return true
end

casp:register_heuristic("udp", heur_casp)
