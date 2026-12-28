// Optional, single-process journal for account rules. Open only a dedicated
// local database. No tokens, session payloads or observation counters are saved.
import {isAbsolute} from 'node:path';
import {lstatSync} from 'node:fs';

export class ModerationDatabase {
  #db;
  #limits;
  #add; #remove; #log; #trim; #replay; #expireRetries; #evict; #due;
  #staffLog; #staffTrim;

  constructor(file, limits) {
    if (typeof file!=='string' || !isAbsolute(file) || /^[\\/]{2}/.test(file))
      throw new Error('Use an absolute local moderation database path');
    const stat=lstatSync(file,{throwIfNoEntry:false});
    if (stat && !stat.isFile()) throw new Error('Expected a moderation database file');
    this.#limits=limits;
    const {DatabaseSync}=process.getBuiltinModule('node:sqlite');
    const db=this.#db=new DatabaseSync(file);
    try {
      db.exec('PRAGMA trusted_schema=OFF; PRAGMA locking_mode=EXCLUSIVE; PRAGMA synchronous=FULL');
      this.#transaction(()=>{
        const version=db.prepare('PRAGMA user_version').get().user_version;
        const app=db.prepare('PRAGMA application_id').get().application_id;
        if (!app && !version && !stat?.size && !db.prepare('SELECT 1 FROM sqlite_schema LIMIT 1').get()) {
          db.exec([
            'CREATE TABLE active(id TEXT UNIQUE NOT NULL, ends INTEGER NOT NULL, data TEXT NOT NULL) STRICT',
            'CREATE INDEX by_expiry ON active(ends)',
            'CREATE TABLE audit(data TEXT NOT NULL) STRICT',
            'CREATE TABLE retries(id TEXT UNIQUE NOT NULL, ends INTEGER NOT NULL, data TEXT NOT NULL) STRICT',
            'CREATE INDEX by_deadline ON retries(ends)',
            'PRAGMA application_id=0x45474d39','PRAGMA user_version=1'
          ].join(';'));
        } else if (app!==0x45474d39 || version!==1) {
          throw new Error('Unrecognized moderation database');
        }
        db.exec('CREATE TABLE IF NOT EXISTS staff_audit(seq INTEGER PRIMARY KEY, data TEXT NOT NULL) STRICT');
        db.exec('CREATE TABLE IF NOT EXISTS review_cases(id TEXT PRIMARY KEY, data TEXT NOT NULL) STRICT');
        db.exec('CREATE TABLE IF NOT EXISTS legacy_bans(kind TEXT NOT NULL, target TEXT NOT NULL, player TEXT, ends INTEGER, data TEXT NOT NULL, PRIMARY KEY(kind,target)) STRICT');
      });
      this.#staffLog=db.prepare('INSERT INTO staff_audit(seq,data) VALUES(?,?)');
      this.#staffTrim=db.prepare('DELETE FROM staff_audit WHERE seq<=?');
      this.#add=db.prepare('INSERT INTO active(id,ends,data) VALUES(?,?,?)');
      this.#remove=db.prepare('DELETE FROM active WHERE id=?');
      this.#due=db.prepare('SELECT data FROM active WHERE ends<=? ORDER BY ends,rowid');
      this.#log=db.prepare('INSERT INTO audit(data) VALUES(?)');
      this.#trim=db.prepare('DELETE FROM audit WHERE rowid<=(SELECT max(rowid) FROM audit)-?');
      this.#replay=db.prepare('INSERT INTO retries(id,ends,data) VALUES(?,?,?)');
      this.#expireRetries=db.prepare('DELETE FROM retries WHERE ends<=?');
      this.#evict=db.prepare('DELETE FROM retries WHERE rowid=(SELECT rowid FROM retries ORDER BY ends,rowid LIMIT 1)');
    } catch (error) {
      db.close();
      throw error;
    }
  }

  #transaction(fn) {
    this.#db.exec('BEGIN EXCLUSIVE');
    try {
      fn();
      this.#db.exec('COMMIT');
    } catch (error) {
      try { this.#db.exec('ROLLBACK'); } catch { /* report the original error */ }
      throw error;
    }
  }

  load() {
    const {limit,historyLimit,replayLimit}=this.#limits;
    const rows=(sql,max)=>{
      const result=this.#db.prepare(sql).all(max+1);
      if (result.length>max) throw new Error('Stored moderation data exceeds configured limits');
      return result.map(row=>({...row,data:JSON.parse(row.data)}));
    };
    return {
      active:rows('SELECT id,ends,data FROM active ORDER BY rowid LIMIT ?',limit),
      history:rows('SELECT data FROM audit ORDER BY rowid LIMIT ?',historyLimit),
      replays:rows('SELECT id,ends,data FROM retries ORDER BY rowid LIMIT ?',replayLimit)
    };
  }

  #end(id) {
    if (this.#remove.run(id).changes!==1) throw new Error('Missing stored action');
  }

  // Commit the decision, its audit event and its retry receipt together,
  // before publishing the change in memory or acknowledging the caller.
  readStaff() {
    return this.#db.prepare('SELECT seq,data FROM staff_audit ORDER BY seq DESC LIMIT 4096')
      .all().reverse().map(({seq,data})=>({...JSON.parse(data),seq}));
  }

  #recordStaff(record) {
    this.#staffLog.run(record.seq,JSON.stringify(record));
    this.#staffTrim.run(record.seq-4096);
  }

  appendStaff(record) { this.#transaction(()=>this.#recordStaff(record)); }

  loadReviews() {
    return this.#db.prepare('SELECT id,data FROM review_cases LIMIT 4097').all()
      .map(({id,data})=>({id,data:JSON.parse(data)}));
  }

  loadLegacy(now) {
    let rows;
    this.#transaction(()=>{
      this.#db.prepare('DELETE FROM legacy_bans WHERE ends<=?').run(now);
      rows=this.#db.prepare('SELECT kind,target,player,ends,data FROM legacy_bans LIMIT 4097').all();
    });
    if (rows.length>4096) throw new Error('Too many stored legacy bans');
    return rows.map(({kind,target,player,ends,data})=>{
      const b=JSON.parse(data);
      if (!['player','hardware'].includes(kind) || !target || player!==b.player_id ||
          (kind==='player' ? b.player_id : b.hwid_hash)!==target ||
          !Number.isSafeInteger(b.banned_at_ms) || ends!==b.expires_at_ms ||
          (ends===null ? b.duration_ms!==null : !Number.isSafeInteger(ends) ||
            !Number.isSafeInteger(b.duration_ms) || b.duration_ms<1 || b.banned_at_ms+b.duration_ms!==ends) ||
          typeof b.reason!=='string' || !Array.isArray(b.evidence_ids) || b.evidence_ids.length>256 ||
          b.evidence_ids.some(v=>typeof v!=='string' || v.length>512))
        throw new Error('Invalid legacy ban record');
      return {kind,target,ban:b};
    });
  }

  changeLegacy({playerBan,hwidBan,removePlayer,removeHardware},now,record) {
    const db=this.#db;
    this.#transaction(()=>{
      db.prepare('DELETE FROM legacy_bans WHERE ends<=?').run(now);
      if (removePlayer) db.prepare('DELETE FROM legacy_bans WHERE player=?').run(removePlayer);
      if (removeHardware) db.prepare("DELETE FROM legacy_bans WHERE kind='hardware' AND target=?").run(removeHardware);
      const write=db.prepare('INSERT OR REPLACE INTO legacy_bans(kind,target,player,ends,data) VALUES(?,?,?,?,?)');
      for (const [kind,b,target] of [['player',playerBan,playerBan?.player_id],['hardware',hwidBan,hwidBan?.hwid_hash]]) {
        if (!b || (b.expires_at_ms!==null && b.expires_at_ms<=now)) continue;
        write.run(kind,target,b.player_id,b.expires_at_ms,JSON.stringify(b));
      }
      const size=db.prepare('SELECT count(*) AS n,coalesce(sum(length(CAST(data AS BLOB))),0) AS bytes FROM legacy_bans').get();
      if (size.n>4096 || size.bytes>32*1024*1024) throw new Error('Legacy ban capacity');
      if (record) this.#recordStaff(record);
    });
  }

  saveReview(row,drop,record) {
    this.#transaction(()=>{
      if (drop) this.#db.prepare('DELETE FROM review_cases WHERE id=?').run(drop);
      this.#db.prepare('INSERT INTO review_cases(id,data) VALUES(?,?) ON CONFLICT(id) DO UPDATE SET data=excluded.data')
        .run(row.case_id,JSON.stringify(row));
      if (record) this.#recordStaff(record);
    });
  }

  write(event,action,evictOldest,staff) {
    this.#transaction(()=>{
      if (staff) this.#recordStaff(staff);
      if (event.event==='applied') this.#add.run(action.action_id,action.expires_at_ms,JSON.stringify(action));
      else this.#end(action.action_id);
      this.#log.run(JSON.stringify(event));
      this.#trim.run(this.#limits.historyLimit);
      this.#expireRetries.run(event.at_ms);
      if (evictOldest) this.#evict.run();
      const operation=event.event==='applied' ? 'apply' : 'revoke';
      this.#replay.run(event.request_id,event.at_ms+this.#limits.replayMs,
        JSON.stringify({operation,action,reason:event.reason_code}));
    });
  }

  expire(now,makeEvent) {
    // A simultaneous expiry spike requires a single commit, even after downtime.
    this.#transaction(()=>{
      for (const {data} of this.#due.all(now)) {
        const action=JSON.parse(data);
        this.#end(action.action_id);
        this.#log.run(JSON.stringify(makeEvent(action)));
      }
      this.#trim.run(this.#limits.historyLimit);
      this.#expireRetries.run(now);
    });
  }

  close() { this.#db.close(); }
}
