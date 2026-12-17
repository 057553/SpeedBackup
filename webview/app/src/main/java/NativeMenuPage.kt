package io.github.yawasau.speedbackup.webview

import org.json.JSONArray
import org.json.JSONObject

/** Deduplicates committed remote LAN IP changes across page switches, resume and stream reconnects. */
internal object RemoteAddressChangeTracker {
    private const val MAX_SEEN = 64
    private val seen = LinkedHashSet<String>()

    @Synchronized fun consume(health: JSONObject?): JSONObject? {
        if (health == null || health.optString("status") != "ready") return null
        val change = health.optJSONObject("addressChange") ?: return null
        val id = change.optString("id").trim().takeIf { it.isNotEmpty() } ?: return null
        val protocol = when (change.optString("protocol").trim().lowercase(java.util.Locale.ROOT)) {
            "webdav" -> "WebDAV"
            "smb" -> "SMB"
            else -> return null
        }
        val oldIp = change.optString("oldIp").trim().takeIf { it.isNotEmpty() } ?: return null
        val newIp = change.optString("newIp").trim().takeIf { it.isNotEmpty() } ?: return null
        if (oldIp == newIp) return null
        if (!seen.add(id)) return null
        while (seen.size > MAX_SEEN) {
            val iter = seen.iterator()
            if (iter.hasNext()) { iter.next(); iter.remove() }
        }
        return obj("id" to id, "protocol" to protocol, "oldIp" to oldIp, "newIp" to newIp)
    }
}

/**
 * End-exclusive record ranges. Records remain intact and in original order.
 * String.length is UTF-16 length, matching the native document validator.
 */
internal fun nativeMenuLogChunks(texts:List<String>):List<IntRange> {
    val chunks=ArrayList<IntRange>()
    var start=0
    while(start<texts.size){
        var end=start
        var characters=0L
        while(end<texts.size&&end-start<16){
            val length=texts[end].length.toLong()
            // Always admit the first row, even when it exceeds the budget.
            if(end>start&&characters+length>8192L)break
            characters+=length
            end++
            if(characters>=8192L)break
        }
        chunks.add(start until end)
        start=end
    }
    return chunks
}

internal fun nativeMenuGroupKey(item:JSONObject):String {
    val label=item.optString("group")
    if(label.isEmpty())return ""
    return item.optString("groupId").takeIf{it.isNotEmpty()}?.let{"id:$it"}?:"label:$label"
}
internal fun nativeMenuBackChoice(item:JSONObject):Boolean = item.getString("id")=="0"&&
    (if(item.has("role"))item.optString("role")=="back" else item.getString("label").startsWith("返回"))
internal fun nativeMenuRestoreGroup(choices:List<JSONObject>,saved:String):String? =
    choices.firstOrNull{nativeMenuGroupKey(it)==saved||it.optString("group")==saved}?.let(::nativeMenuGroupKey)
internal class NativeMenuOptionGroup(val key:String,val label:String,val rank:Int) {
    val items=ArrayList<JSONObject>()
}
internal class NativeMenuOptionIndex(choices:List<JSONObject>,hidden:(JSONObject)->Boolean,legacyRank:(String)->Int) {
    val options=ArrayList<JSONObject>()
    val ungrouped=ArrayList<JSONObject>()
    val byKey=LinkedHashMap<String,NativeMenuOptionGroup>()
    val groups:List<NativeMenuOptionGroup>
    init {
        for(item in choices){
            if(item.optBoolean("setting")||hidden(item))continue
            options.add(item)
            val key=nativeMenuGroupKey(item)
            if(key.isEmpty()){ungrouped.add(item);continue}
            byKey.getOrPut(key){
                val label=item.optString("group")
                NativeMenuOptionGroup(key,label,when(item.optString("groupId")){"backup"->0;"restore"->1;"network","tools"->2;else->legacyRank(label)})
            }.items.add(item)
        }
        groups=byKey.values.sortedBy{it.rank}
    }
}
// Choices are immutable for this page. Only local/remote mode changes visibility;
// disabled state is evaluated from live health on every render, never cached here.
internal class NativeMenuOptionCache(private val choices:List<JSONObject>,private val legacyRank:(String)->Int) {
    private var localMode:Boolean?=null
    private var index:NativeMenuOptionIndex?=null
    fun get(local:Boolean,hidden:(JSONObject)->Boolean):NativeMenuOptionIndex {
        if(index==null||localMode!=local){index=NativeMenuOptionIndex(choices,hidden,legacyRank);localMode=local}
        return index!!
    }
}

/**
 * Pure state machine for the menu backup-stats card.
 * Retains last good stats across same-target foreground re-verification and
 * transient offline states, while immediately clearing on target changes and
 * rejecting stale responses from superseded epochs or targets.
 */
internal class NativeBackupStatsState {
    companion object {
        @Volatile private var lastGood:Pair<String,String>?=null
    }
    private val seeded=lastGood
    var stats:JSONObject?=seeded?.second?.let{runCatching{JSONObject(it)}.getOrNull()}
        private set
    var statusNotice:JSONObject?=null
        private set
    var targetKey:String=if(stats!=null) seeded?.first.orEmpty() else ""
        private set
    var loading:Boolean=false
        private set
    var epoch:Long=0L
        private set
    var requestTargetKey:String=""
        private set
    var needsRefresh:Boolean=false

    fun resolveTargetKey(health:JSONObject,localMode:Boolean):String {
        val explicit=health.optString("targetKey")
        if(explicit.isNotEmpty())return explicit
        return if(localMode)"local" else "remote:${health.optString("protocol")}"
    }

    fun hasValidStatsFor(currentTargetKey:String):Boolean {
        val s=stats?:return false
        return s.optBoolean("ok") && targetKey.isNotEmpty() && targetKey==currentTargetKey
    }

    fun hasTerminalNoticeFor(currentTargetKey:String):Boolean {
        return statusNotice!=null && targetKey.isNotEmpty() && targetKey==currentTargetKey
    }

    /** Clears stats and bumps epoch so any in-flight fetch is ignored. */
    fun clearAll():Long {
        stats=null
        statusNotice=null
        targetKey=""
        loading=false
        requestTargetKey=""
        needsRefresh=false
        return ++epoch
    }

    /** Cancels in-flight loading without discarding cached stats for the same target. */
    fun cancelInFlight():Long {
        loading=false
        requestTargetKey=""
        return ++epoch
    }

    /**
     * Reconciles a health update against the cached target.
     * Returns true if the backup target changed (old stats were cleared).
     */
    fun syncTarget(newTargetKey:String):Boolean {
        val hadOtherTarget=(targetKey.isNotEmpty()&&targetKey!=newTargetKey)||
            (requestTargetKey.isNotEmpty()&&requestTargetKey!=newTargetKey)
        if(hadOtherTarget){
            clearAll()
            return true
        }
        return false
    }

    /** Begins a stats fetch for [currentTargetKey]; returns the assigned epoch. */
    fun beginLoad(currentTargetKey:String):Long {
        syncTarget(currentTargetKey)
        val assigned=++epoch
        loading=true
        requestTargetKey=currentTargetKey
        needsRefresh=false
        return assigned
    }

    /**
     * Applies a completed stats response only if it matches both [responseEpoch]
     * and [currentTargetKey]. Accepts either ok=true stats or explicit terminal
     * status notices (needsSelection / errorKind), while ignoring waitingHealth
     * and late/mismatched responses.
     */
    fun finishLoad(responseEpoch:Long,reqTargetKey:String,parsed:JSONObject?,currentTargetKey:String):Boolean {
        if(responseEpoch!=epoch)return false
        loading=false
        requestTargetKey=""
        if(parsed==null)return false
        if(reqTargetKey!=currentTargetKey)return false
        val parsedTarget=parsed.optString("targetKey")
        if(parsedTarget.isNotEmpty()&&parsedTarget!=currentTargetKey)return false
        if(parsed.optBoolean("ok")){
            stats=parsed
            statusNotice=null
            targetKey=currentTargetKey
            lastGood=currentTargetKey to parsed.toString()
            return true
        }
        if(parsed.optBoolean("waitingHealth"))return false
        val isTerminalNotice=parsed.optBoolean("needsSelection")||parsed.optString("errorKind").isNotEmpty()
        if(!isTerminalNotice)return false
        stats=null
        statusNotice=parsed
        targetKey=currentTargetKey
        return true
    }

    /** Builds the rendered backupStats JSON object for the UI card. */
    fun renderCard(health:JSONObject,localMode:Boolean,allowed:Boolean,refreshId:String,selectId:String=""):JSONObject {
        val currentTarget=resolveTargetKey(health,localMode)
        val hasCached=hasValidStatsFor(currentTarget)
        val hasNotice=hasTerminalNoticeFor(currentTarget)
        val base=when{
            hasCached->JSONObject(stats!!.toString())
            hasNotice->JSONObject(statusNotice!!.toString())
            else->JSONObject()
        }
        // A single target label contains the on-disk directory name. Keep its spelling in either locale.
        if(hasCached && base.optInt("setCount")<=1)base.put("literalLabel",true)
        if(!hasCached && !hasNotice){
            base.put("location",if(localMode)"local" else "remote")
            val source=if(localMode)"本地備份" else when(health.optString("protocol")){
                "webdav"->"WebDAV"; "smb"->"SMB"; else->"遠端備份"
            }
            base.put("label",source)
        }
        if(!allowed){
            val hStatus=health.optString("status","offline")
            val hReason=health.optString("reason")
            if(hasCached){
                // Preserve last good numbers & card height on same target.
                base.put("ok",true)
                base.put("loading",hStatus=="checking")
                base.put("statsState",if(hStatus=="checking")"updating" else "stale")
                base.put("refreshId","")
            }else{
                base.put("ok",false)
                base.put("loading",false)
                base.put("blockedHint",when{
                    hStatus=="checking"->"等待遠端連線驗證完成…"
                    hReason in setOf("no_lan","no_lan_cellular")->"未連接區域網路，暫停遠端統計"
                    else->"遠端未連線，暫停目錄統計"
                })
                base.put("refreshId","")
            }
            base.put("selectId","")
        }else if(hasNotice){
            val needsSelection=base.optBoolean("needsSelection")
            base.put("ok",false)
            base.put("loading",loading)
            base.put("statsState","fresh")
            base.put("selectId",if(needsSelection)selectId else "")
            base.put("refreshId",if(needsSelection&&selectId.isNotEmpty())"" else refreshId)
        }else{
            base.put("loading",loading)
            base.put("statsState",if(loading&&hasCached)"updating" else "fresh")
            base.put("refreshId",refreshId)
            base.put("selectId","")
        }
        return base
    }
}

// One explicit tap may wait for the already running probe. Never start a
// new probe here or carry an action over to a different endpoint or route.
internal data class PendingBackupTap(val id:String,val target:String,val generation:Long,val deadline:Long) {
    fun matches(key:String,probe:Long,now:Long):Boolean =
        target.isNotEmpty() && target==key && generation>0 && generation==probe && now<deadline
}

/** Native owner of menu choices. A successful submission is terminal and never retried. */
internal class NativeMenuPage(private val session:NativeSession):NativePage {
    private var pendingBackup:PendingBackupTap?=null
    fun cancelBackupTap(){pendingBackup=null}

    private fun checkingRemote()=menu.optBoolean("idleMain") && menu.optBoolean("healthEnabled") &&
        !localMode() && !session.finished && !submissionBlocked &&
        health.optString("status")=="checking" && health.optString("targetKey").isNotEmpty() &&
        health.optLong("generation")>0

    private fun canWait(item:JSONObject)=checkingRemote() && group=="id:backup" && panel==1 &&
        item.optString("groupId")=="backup" && item.optString("remote") in setOf("backup","only","connected") &&
        item.optString("source")!="manage" && item.optString("role")=="action"

    private fun waitForBackup(id:String){
        val tap=PendingBackupTap(id,health.optString("targetKey"),health.optLong("generation"),
            android.os.SystemClock.elapsedRealtime()+1200)
        pendingBackup=tap
        session.later(1200){
            if(pendingBackup===tap){
                cancelBackupTap()
                if(visible&&!session.finished){
                    session.status="連線仍在驗證中，請稍後再選擇備份項目。"
                    session.emit()
                }
            }
        }
    }

    private fun consumeBackupTap():Boolean {
        val tap=pendingBackup?:return false
        if(!visible || session.finished || submissionBlocked || group!="id:backup" || panel!=1 ||
            connectionPrompt.showing || locationChoice!=null || destinationPicker!=null || scheduleOpen){
            cancelBackupTap()
            return false
        }
        val now=android.os.SystemClock.elapsedRealtime()
        val status=health.optString("status")
        if(!tap.matches(health.optString("targetKey"),health.optLong("generation"),now) ||
            (status!="checking" && status!="ready")){
            cancelBackupTap()
            session.status=when {
                status=="offline" -> "遠端未連線，未啟動備份。"
                now>=tap.deadline -> "連線驗證逾時，請重新選擇備份項目。"
                else -> "連線狀態已變更，請重新選擇備份項目。"
            }
            return false
        }
        if(status=="checking")return false
        cancelBackupTap()
        // Re-run live visibility, action and destination checks before submission.
        choose(tap.id)
        return true
    }
    private val controls get()=session.controls
    private lateinit var menu:JSONObject
    override val awaitHostNavigationAfterFinish:Boolean
        get()=menu.optBoolean("managed")||menu.optBoolean("preparing")
    private var health=JSONObject()
    private var healthTransport:NativeApi?=null
    private var healthEpoch=0L
    private var healthConfirmedForOffer=false
    @Volatile private var addressChangeNotice:JSONObject?=null
    private fun trackAddressChange(update:JSONObject){
        RemoteAddressChangeTracker.consume(update)?.let { addressChangeNotice=it }
    }
    private var retriedDiscovery=false
    private val connectionPrompt=NativeConnectionPrompt(session,
        eligible={visible&&locationChoice==null&&panel==1&&legal.isEmpty()&&!wallpaper&&!session.finished&&menu.optBoolean("healthEnabled")&&!localMode()&&health.optString("protocol") in setOf("smb","webdav")&&health.optBoolean("lanAvailable")},
        automatic={health.optString("status")=="offline"&&health.optBoolean("autoDiscovery")&&healthConfirmedForOffer&&health.optString("reason") in setOf("account_missing","password_missing","discovery_unconfigured","discovery_failed","auth_failed","share_required")},
        protocolFilter={NativeDiscovery.normalizeProtocol(health.optString("protocol"))})
    private fun localMode()=menu.optBoolean("healthLocal")||health.optString("protocol")=="local"
    private fun hidden(item:JSONObject)= (localRestoreParent() && item.optString("groupId")=="tools" && !item.optBoolean("setting")) || menu.optBoolean("healthEnabled") && (if(localMode()) item.optString("remote") in setOf("only","setup") else item.optString("remote")=="local")
    private fun blocked(item:JSONObject)=session.finished||(menu.optBoolean("healthEnabled")&&when(item.optString("remote")){
        "local"->!localMode()
        "connected"->localMode()||health.optString("status")!="ready"
        "","setup"->false
        else->!localMode()&&health.optString("status")!="ready"
    })
    private var locationChoice:JSONObject?=null
    private var locationError=""
    private var chooseProtocol=false
    private var destinationPicker:NativePickerController?=null
    private var missingSource=""
    private var emptyRestore=false
    private fun canSwitchLocation()=menu.getJSONArray("info").length()>0 && (!menu.optBoolean("healthLocal") || localRestoreParent())
    private fun openLocation(){
        if(session.finished||submissionBlocked||!canSwitchLocation())return
        connectionPrompt.pause()
        locationError=""
        chooseProtocol=false
        locationChoice=JSONObject(session.api.get("backup-location"))
        val choice=locationChoice!!
        if(choice.optString("value")=="local" && choice.optString("destination").isNotBlank()){
            try { choice.put("sets",JSONObject(session.api.get("local-backup-sets"))) }
            catch(e:java.io.IOException){ locationError="無法讀取本地備份目錄："+e.localizedMessage.orEmpty() }
        }
        session.emit()
    }
    private fun pickDestination(choice:JSONObject, actionId:String?=null, mode:String=choice.getString("value")){
        locationChoice=choice
        val previous=choice.optString("destination")
        val field=obj("key" to "Output_path","value" to if(emptyRestore)"" else previous)
        destinationPicker=NativePickerController(session,if(emptyRestore)"source:catalog" else "backup",field,if(emptyRestore)obj("path" to previous) else null){
            destinationPicker=null
            val selected=field.optString("value")
            if(selected.isEmpty()||(selected==previous&&!emptyRestore)){
                if(emptyRestore)locationChoice=null
                emptyRestore=false
                session.emit()
            }else{
                emptyRestore=false
                saveLocation(mode,selected,actionId)
            }
        }
        destinationPicker!!.loadInitial()
    }
    private fun saveLocation(value:String,destination:String?=null,actionId:String?=null){
        val choice=locationChoice?:return
        if(value=="remote" && destination==null && !choice.optBoolean("remoteConfigured",true)){
            chooseProtocol=true;locationError="";session.emit();return
        }
        if(value=="local" && destination==null && choice.has("destination") && choice.optString("destination").isEmpty()){pickDestination(choice,mode=value);return}
        if(!localRestoreParent() && destination==null && value==choice.optString("value")){locationChoice=null;session.emit();return}
        try{
            val request=obj("value" to value,"revision" to choice.getString("revision"))
            if(destination!=null)request.put("destination",destination)
            if(actionId!=null)request.put("continueChoice",actionId)
            val result=session.api.post("backup-location",request.toString())
            locationChoice=null;clearBackupStats();stopHealth();session.finish(result)
        }catch(e:Exception){
            locationError="儲存失敗：${e.message}。請確認目前設定。"
            // Never infer success from an optimistic choice, even after a lost reply.
            try{locationChoice=JSONObject(session.api.get("backup-location"))}catch(_:Exception){}
            refreshHealth();session.emit()
        }
    }
    private fun healthModel():JSONObject {
        val state=if(localMode())"local" else if(health.optString("status") in setOf("ready","checking"))health.optString("status") else if(health.optBoolean("lanAvailable")&&connectionPrompt.scanning)"discovering" else if(health.optBoolean("lanAvailable")&&connectionPrompt.found)"setup" else health.optString("status","offline")
        val dialect=health.optString("smbDialect").takeIf{it in setOf("2.0.2","2.1","3.0","3.0.2","3.1.1")}.orEmpty()
        val protocol=when(health.optString("protocol")){"smb"->if(state=="ready"&&dialect.isNotEmpty())"SMB $dialect" else "SMB";"webdav"->"WebDAV";else->"遠端"}
        val reason=when(health.optString("reason")){
            "account_missing"->"未設定帳號，伺服器要求驗證"
            "password_missing"->"未設定密碼，伺服器要求驗證"
            "discovery_unconfigured"->"尚未設定連線設備，請選擇設備並設定帳密"
            "no_lan"->"未連接區域網路"
            "no_lan_cellular"->"未連接區域網路（目前僅行動網路）"
            "auth_failed"->"帳號或密碼錯誤"
            "account_unavailable"->"帳戶已鎖定、停用或密碼已過期"
            "access_denied"->"伺服器拒絕存取，請檢查權限"
            "share_required"->"未指定分享名稱"
            "share_missing"->"分享名稱或路徑不存在"
            "path_missing"->"遠端路徑不存在"
            "timeout"->"連線逾時"
            "protocol_error"->"協定或驗證方式不相容"
            "server_error"->"伺服器發生錯誤"
            "rate_limited"->"請求過於頻繁，請稍後重試"
            "address_changed"->"設備位址已變更，請重新選擇並確認連線設定"
            "discovery_failed"->"無法找到已選定的遠端設備"
            "invalid_address"->"位址格式錯誤"
            "invalid_config"->"設定無法讀取或格式錯誤"
            "local_error"->"本機連線元件初始化失敗"
            "monitor_stopped"->"連線狀態服務已中斷，請重新開啟主選單"
            "config_changed"->"設定已變更，等待重新驗證"
            else->"無法連線，請檢查位址、網路或日誌"
        }
        val label=when(state){"local"->if(menu.optBoolean("healthLocal"))"本地恢復" else "本地備份";"ready"->"$protocol 已連線";"discovering"->"$protocol：掃描中";"setup"->"已發現服務，請選擇設備以確認連線";"checking"->"$protocol：驗證連線中";else->if(health.optBoolean("lanAvailable")&&connectionPrompt.error.isNotEmpty())connectionPrompt.error else if(health.optBoolean("lanAvailable")&&connectionPrompt.searched&&!connectionPrompt.found)"未發現 SMB／WebDAV 服務，請檢查網路或手動設定" else "$protocol 未連線：$reason"}
        val button=controls.node("health:refresh","button",label){kind,_,_->
            if(kind=="long" || (kind=="click" && localMode()))openLocation()
            else if(kind=="click"&&!localMode()){
                if(panel==1&&health.optBoolean("lanAvailable")&&health.optString("protocol") in setOf("smb","webdav"))connectionPrompt.reopen()
                else if(healthTransport==null)startHealth() else refreshHealth()
                session.emit()
            }
        }.put("modeSwitch",canSwitchLocation())
        val network=health.optJSONObject("network")?:JSONObject()
        val rows=network.optJSONArray("rows")?:JSONArray()
        val warning=listOf(network.optString("detail"),if(state=="ready"&&health.optString("protocol")=="smb"&&dialect.isEmpty())"SMB 協定版本未回報" else "").filter{it.isNotEmpty()}.joinToString("\n")
        val daemons=JSONArray()
        val daemonState=health.optJSONObject("daemons")?:JSONObject()
        for((key,name) in listOf("rust" to "Rust daemon","dex" to "Dex daemon")) {
            val daemon=daemonState.optJSONObject(key)?:JSONObject()
            val status=daemon.optString("status","checking")
            val failures=daemon.optJSONArray("failures")
            val failedNames=if(failures==null)"" else (0 until failures.length()).mapNotNull { i ->
                val item=failures.optJSONObject(i) ?: return@mapNotNull null
                val component=item.optString("name").takeIf { it.isNotBlank() } ?: return@mapNotNull null
                val cause=when(item.optString("reason")) {
                    "process_exited" -> "程序已結束"
                    "timeout" -> "握手逾時"
                    "monitor_stopped" -> "狀態監測已中斷"
                    else -> "握手失敗"
                }
                "${component}（$cause）"
            }.joinToString("、")
            val detail=when(daemon.optString("reason")){"process_exited"->"程序已結束";"timeout"->"握手逾時";"monitor_stopped"->"狀態監測已中斷";else->"握手失敗"}
            val label=when(status){"ready"->"$name 已連線";"idle"->"$name 尚未啟動";"checking"->"$name 驗證中";else->"$name 異常：${if(failedNames.isNotBlank())failedNames else detail}"}
            daemons.put(obj("state" to status,"title" to name,"caption" to when(status){"ready"->"已連線";"idle"->"尚未啟動";"checking"->"驗證中";else->"異常"},"label" to label))
        }
        val caption=when(state){"local"->label;"ready"->"已連線";"checking"->"驗證中";"discovering"->"掃描中";"setup"->"待設定";else->"未連線"}
        return button.put("title",if(state=="local")"備份與恢復位置" else protocol).put("caption",caption).put("daemons",daemons).put("state",state).put("protocol",health.optString("protocol")).put("rows",rows).put("detail",warning).put("translateDetail",true)
    }
    private var streamFailures=0
    private var healthRetry:java.util.concurrent.ScheduledFuture<*>?=null
    private fun healthStreamStopped(){
        if(pendingBackup!=null)session.status="連線監測中斷，未啟動備份。"
        cancelBackupTap()
        val daemons=health.optJSONObject("daemons")?:JSONObject()
        for(key in listOf("rust","dex","services")){
            val group=daemons.optJSONObject(key)?:JSONObject()
            // Lost observation is not evidence of a failed daemon.
            if(group.optString("status")=="offline"&&group.optString("reason")!="monitor_stopped")continue
            group.put("status",if(streamFailures<=3)"checking" else "offline").put("reason","monitor_stopped")
            group.remove("failures")
            daemons.put(key,group)
        }
        health.put("daemons",daemons)
        if(health.optString("status")!="local"){
            if(health.optString("status")!="offline"||health.optString("reason") !in setOf("no_lan","no_lan_cellular","timeout"))health.put("reason","monitor_stopped")
            health.put("status","offline")
        }
    }

    private fun startHealth(){
        if(session.finished||!menu.optBoolean("healthEnabled")||healthTransport!=null)return
        healthRetry?.cancel(false);healthRetry=null
        val epoch=++healthEpoch;val api=session.api.fork();healthTransport=api
        val opened=android.os.SystemClock.elapsedRealtime()
        var received=false
        val initialGeneration=health.optLong("generation",-1);var sawChecking=false
        healthConfirmedForOffer=false
        Thread({try{api.observeRemoteHealth{line->val update=JSONObject(line);session.execute{if(epoch==healthEpoch&&visible&&!session.finished){
            val prevKey="${health.optString("protocol")}:${health.optString("status")}"
            if(!received&&streamFailures>0)session.diagnostic("native-health:resumed:$streamFailures")
            received=true
            val groups=update.optJSONObject("daemons")
            for(key in listOf("rust","dex")){
                val group=groups?.optJSONObject(key)?:continue
                val state=group.optString("status")
                if(state!=health.optJSONObject("daemons")?.optJSONObject(key)?.optString("status")&&state in setOf("checking","idle","offline","ready")){
                    val cause=if(group.optString("reason")=="monitor_stopped")"monitor" else "probe"
                    session.diagnostic("native-health:$key:$state:$cause")
                }
            }
            health=update
            trackAddressChange(health)
            if(consumeBackupTap())return@execute
            val nextKey="${health.optString("protocol")}:${health.optString("status")}"
            val nextTarget=backupStatsState.resolveTargetKey(health,localMode())
            val targetChanged=backupStatsState.syncTarget(nextTarget)
            if(targetChanged){
                backupStatsTransport?.close()
                backupStatsTransport=null
            }
            if(health.optString("status")=="checking")sawChecking=true
            healthConfirmedForOffer=health.optString("status")=="offline"&&(sawChecking||health.optLong("generation",-1)>initialGeneration)
            if(localMode()||health.optString("status")=="ready"&&!connectionPrompt.manualSearch)connectionPrompt.connected()
            if(!backupStatsAllowed()){
                stopBackupStats()
            }else if((prevKey!=nextKey||targetChanged)&&health.optString("status") in setOf("ready","local")){
                if(panel==1)loadBackupStats(true) else backupStatsState.needsRefresh=true
            }
            if(health.optString("status")=="ready"||!health.optBoolean("lanAvailable")||healthConfirmedForOffer&&health.optString("reason") !in setOf("discovery_failed","cancelled","config_changed"))retriedDiscovery=false
            if(!retriedDiscovery&&healthConfirmedForOffer&&health.optBoolean("trackingActive")&&health.optBoolean("lanAvailable")&&health.optString("reason")=="discovery_failed"){
                retriedDiscovery=true
                refreshHealth()
            }else connectionPrompt.start()
            session.emit()
        }}}}
            catch(e:Exception){session.execute{if(epoch==healthEpoch&&visible&&!session.finished){
                if(received&&android.os.SystemClock.elapsedRealtime()-opened>=10000L)streamFailures=0
                streamFailures=(streamFailures+1).coerceAtMost(6)
                val delayMs=250L shl (streamFailures-1)
                session.diagnostic("native-health:retry:$streamFailures:$delayMs:"+e.javaClass.simpleName)
                healthRetry=session.later(delayMs){
                    if(epoch==healthEpoch&&visible&&!session.finished&&healthTransport==null)startHealth()
                }
                healthTransport=null
                healthStreamStopped()
                session.emit()
            }}}
            finally{api.close()}},"remote-health-events").apply{isDaemon=true;start()}
    }
    private fun refreshHealth(checkStats:Boolean=false){
        val epoch=healthEpoch
        Thread({try{session.api.fork().use{it.post("remote-refresh","")}}
            catch(_:Exception){session.execute{if(epoch==healthEpoch&&visible&&!session.finished){session.diagnostic("native-health:refresh-failed");if(healthTransport==null&&healthRetry?.isDone!=false)startHealth()}}}
            finally{
                if(checkStats)session.execute{
                    if(epoch==healthEpoch&&visible&&!session.finished&&panel==1&&backupStatsAllowed())loadBackupStats()
                }
            }
        },"remote-health-refresh").apply{isDaemon=true;start()}
    }
    private val backupStatsState=NativeBackupStatsState()
    @Volatile private var backupStatsTransport:NativeApi?=null
    private fun stopBackupStats(){
        backupStatsState.cancelInFlight()
        backupStatsTransport?.close()
        backupStatsTransport=null
    }
    private fun clearBackupStats(){
        backupStatsState.clearAll()
        backupStatsTransport?.close()
        backupStatsTransport=null
    }
    private fun backupStatsAllowed():Boolean = localMode() || health.optString("status")=="ready"
    private fun loadBackupStats(force:Boolean=false, retry:Boolean=true){
        if(session.finished||!menu.optBoolean("idleMain"))return
        val currentTarget=backupStatsState.resolveTargetKey(health,localMode())
        if(backupStatsState.syncTarget(currentTarget)){
            backupStatsTransport?.close();backupStatsTransport=null
        }
        if(!backupStatsAllowed()){stopBackupStats();if(visible)session.emit();return}
        // A ready transition can coincide with the first panel request.
        // Closing its transport does not cancel the daemon's WebDAV scan.
        if(backupStatsState.loading && backupStatsState.requestTargetKey==currentTarget) return
        val effectiveForce=force||backupStatsState.needsRefresh
        if(!effectiveForce&&(backupStatsState.hasValidStatsFor(currentTarget)||backupStatsState.hasTerminalNoticeFor(currentTarget)||backupStatsState.loading))return
        if(effectiveForce){backupStatsTransport?.close();backupStatsTransport=null}
        val epoch=backupStatsState.beginLoad(currentTarget)
        val api=session.api.fork()
        backupStatsTransport=api
        if(visible)session.emit()
        Thread({
            val parsed=try{JSONObject(api.get("backup-stats"))}catch(_:Exception){null}
            finally{api.close()}
            session.execute{
                if(!session.finished){
                    if(backupStatsTransport===api)backupStatsTransport=null
                    val latestTarget=backupStatsState.resolveTargetKey(health,localMode())
                    if(epoch==backupStatsState.epoch){
                        val transient = parsed?.optString("errorKind")=="stats_failed" &&
                            !parsed.optBoolean("needsSelection") &&
                            parsed.optString("targetKey",currentTarget)==currentTarget
                        if(retry && transient && latestTarget==currentTarget && !localMode()){
                            session.diagnostic("backup-stats:retry-once")
                            session.later(900L){
                                if(!session.finished && epoch==backupStatsState.epoch){
                                    backupStatsState.cancelInFlight()
                                    backupStatsState.needsRefresh=true
                                    if(visible && panel==1 && backupStatsAllowed() &&
                                        currentTarget==backupStatsState.resolveTargetKey(health,localMode())){
                                        loadBackupStats(force=true,retry=false)
                                    }else if(visible)session.emit()
                                }
                            }
                        }else{
                            backupStatsState.finishLoad(epoch,currentTarget,parsed,latestTarget)
                            session.emit()
                        }
                    }
                }
            }
        },"menu-backup-stats").apply{isDaemon=true;start()}
    }
    private fun stopHealth(){cancelBackupTap();++healthEpoch;healthRetry?.cancel(false);healthRetry=null;streamFailures=0;healthTransport?.close();healthTransport=null}
    override fun close(){
        // Session shutdown may also call close from its deadline thread.
        // Only resource cancellation happens here; model state stays session-owned.
        synchronized(logIoLock){
            logClosed.set(true)
            logTransport?.close();logTransport=null
            logWorker.shutdownNow()
        }
        connectionPrompt.close();stopHealth();stopBackupStats()
    }
    private var choices=emptyList<JSONObject>()
    private lateinit var optionCache:NativeMenuOptionCache
    private var panel=1
    private var revision=0L
    private var group=""
    private var text=""
    private val picked=linkedSetOf<String>()
    private var legal=""
    private var wallpaper=false
    private var theme=false
    private var scheduleOpen=false
    private var scheduleChoiceId=""
    private var scheduleData=JSONObject()
    private var scheduleForm:JSONObject?=null
    private var scheduleEditId=""
    private var scheduleRev=0L
    private var scheduleSaving=false
    private var scheduleError=""
    private var scheduleStatus=""
    private fun refreshSchedule(){
        runCatching{JSONObject(session.api.get("schedule"))}.onSuccess{
            scheduleData=it;scheduleRev++
            menu.put("schedule",it)
        }
    }
    private fun isScheduleLabel(label:String)=label in setOf("排程備份","排程备份","调度备份","定時備份","定时备份")
    private fun scheduleSummaryText(s:JSONObject?):String {
        if(s==null || !s.optBoolean("enabled"))return "每日定時自動背景備份，不需手動操作"
        val time=s.optString("time","03:00").ifBlank{"03:00"}
        val charge=if(s.optBoolean("charge",true))"僅充電" else "不限充電"
        val min=s.optInt("minimum",30)
        val daemon=if(s.optBoolean("daemonRunning"))"監聽運行中" else "監聽未啟動"
        return "每天 $time · $charge · >$min% · $daemon"
    }
    private var licenses:JSONObject?=null
    private var search=""
    private var visible=false
    private var pingAt=0L
    private var remaining=30000L
    private var submissionBlocked=false
    private var openingChoice=false
    private var readingSsaid=false
    private var logFiles=emptyList<String>()
    private var logCategory="own"
    private var allLogFiles=emptyList<String>()
    private fun systemLog(name:String)=name.substringAfterLast("/").removePrefix("console-crash-").let{it.startsWith("logcat-")||it.startsWith("native-tombstone-")||it.startsWith("anr-")}
    private fun selectLogFiles(){logFiles=allLogFiles.filter{systemLog(it)==(logCategory=="system")};logFilePage=0;if(logFile !in logFiles)logFile=logFiles.firstOrNull().orEmpty()}
    private var logSource=""
    private var logSources=emptyList<JSONObject>()
    private var logFile=""
    private var logFilePage=0
    private var logFileEmpty=false
    private var logLevel="ALL"
    private var logRecords=emptyList<JSONObject>()
    private var logRecordChunks=emptyList<IntRange>()
    private var logEmpty=true
    private var logLimited=false
    private val logIoLock=Any()
    private val logClosed=java.util.concurrent.atomic.AtomicBoolean()
    private val logWorker=java.util.concurrent.ThreadPoolExecutor(
        1,1,0L,java.util.concurrent.TimeUnit.MILLISECONDS,
        java.util.concurrent.ArrayBlockingQueue<Runnable>(1),
        java.util.concurrent.ThreadFactory{r->Thread(r,"native-log-reader").apply{isDaemon=true}})
    // Transport access is protected by logIoLock, including deadline-thread close.
    private var logTransport:NativeApi?=null
    private var logGeneration=0L
    private var logLoading=false
    private var logError=""
    private fun readLog(preferMain:Boolean=false){
        if(logClosed.get()||session.finished)return
        val generation=++logGeneration
        logRecordChunks=emptyList()
        // Snapshot every filter on the session executor. Never read mutable
        // page/session selection state from the worker.
        val source=logSource
        val category=logCategory
        val level=logLevel
        val requestedFile=logFile
        val oldFiles=logFiles
        logLoading=true;logError=""
        logRecords=emptyList();logEmpty=false;logFileEmpty=false;logLimited=false
        synchronized(logIoLock){
            if(logClosed.get())return
            logTransport?.close()
            logTransport=null
            // Keep at most the active read and the latest pending read.
            logWorker.queue.clear()
            val transport=session.api.fork()
            logTransport=transport
            logWorker.execute {
                try{
                    transport.use { reader->
                        val sources=JSONArray(reader.get("diagnostic-sources")).modelObjects()
                        val files=JSONArray(if(source.isEmpty())reader.get("diagnostic-files")
                            else reader.post("diagnostic-files",JSONObject().put("source",source).toString())).strings()
                        val filtered=files.filter{systemLog(it)==(category=="system")}
                        val file=if(!preferMain&&requestedFile in filtered)requestedFile
                            else filtered.find{it=="main.log"||it.endsWith("/main.log")}?:filtered.firstOrNull().orEmpty()
                        val result=if(file.isEmpty())null else JSONObject(reader.post("diagnostic-view",
                            JSONObject().put("file",file).put("level",level).put("source",source).toString()))
                        val records=result?.getJSONArray("records")?.modelObjects()?:emptyList()
                        // Validate before handing the result to render.
                        val recordChunks=nativeMenuLogChunks(records.map{it.getString("text")})
                        sources.forEach{it.getString("id")}
                        session.execute{
                            if(!logClosed.get()&&!session.finished&&generation==logGeneration&&
                                source==logSource&&category==logCategory&&level==logLevel){
                                logSources=sources;allLogFiles=files;logFiles=filtered;logFile=file
                                if(oldFiles!=filtered)logFilePage=0
                                logRecords=records
                                logRecordChunks=recordChunks
                                logEmpty=result==null||records.isEmpty()
                                logLimited=result?.optBoolean("limited")?:false
                                logFileEmpty=result?.optBoolean("fileEmpty")?:false
                                logLoading=false;logError=""
                                session.emit()
                            }
                        }
                    }
                }catch(_:Exception){
                    session.execute{
                        if(!logClosed.get()&&!session.finished&&generation==logGeneration){
                            logLoading=false;logEmpty=false
                            logError="日誌預覽載入失敗，可重新整理或匯出除錯包。"
                            // Do not overwrite export/share status or expose exception bodies.
                            session.emit()
                        }
                    }
                }finally{
                    transport.close()
                    synchronized(logIoLock){if(logTransport===transport)logTransport=null}
                }
            }
        }
    }
    private fun pickOperationSource(id:String,kind:String,start:String="",targetKey:String=""){
        missingSource=when(kind){
            "wifi"->"此目錄沒有 Wi-Fi 備份"
            "media"->"此目錄沒有自定義資料夾備份"
            "archive"->"此目錄沒有可校驗的壓縮檔"
            "settings"->"找不到可匯入的備份設定（backup_settings.json 或舊版 backup_settings.conf）"
            "restore-settings"->"找不到舊版恢復設定（restore_settings.conf）"
            "apps"->"此目錄沒有應用備份"
            "manage"->"請選擇要管理的備份目錄"
            "ssaid"->"此目錄沒有包含 SSAID 的應用備份"
            else->"此目錄沒有此操作需要的備份"
        }
        val field=obj("key" to "Output_path","value" to "")
        val initial=if(start.isEmpty())null else obj("path" to start)
        destinationPicker=NativePickerController(session,"source:$kind",field,initial){
            val selected=field.getString("value")
            destinationPicker=null;missingSource=""
            if(selected.isEmpty())session.emit() else submit("choose-source",id+"\n"+selected,targetKey)
        }
        destinationPicker!!.loadInitial()
    }

    private fun submit(route:String,value:String,targetKey:String=""){
        if(session.finished||submissionBlocked)return
        try{
            val item=if(route=="choose" || route=="choose-source")choices.firstOrNull{it.optString("id")==value.substringBefore('\n')}else null
            val request=if(item?.optString("source")=="manage"){
                if(targetKey.isEmpty() || targetKey!=health.optString("targetKey") || blocked(item)){
                    session.status="備份位置已變更或無法使用，請重新選擇備份管理。"
                    session.emit()
                    return
                }
                val id=value.substringBefore('\n')
                id+"\ntarget:"+targetKey+value.removePrefix(id)
            } else value
            openingChoice=item!=null && !nativeMenuBackChoice(item)
            readingSsaid=item?.optString("source")=="ssaid"
            if(readingSsaid)session.emit()
            val result=session.api.post(route,request)
            if(result.startsWith("LOCAL_SOURCE_MISSING\n")){
                val id=value.substringBefore('\n')
                val sourceChoice=choices.first{it.getString("id")==id}
                openingChoice=false;readingSsaid=false
                pickOperationSource(id,sourceChoice.getString("source"),result.substringAfter('\n',""),targetKey)
                return
            }
            stopHealth();session.finish(result,returning=awaitHostNavigationAfterFinish && (menu.optBoolean("preparing") || item?.let(::nativeMenuBackChoice)==true))
        }
        catch(e:java.io.IOException){
            if(e !is NativeApi.ApiFailure){submissionBlocked=true;session.status="提交結果尚未確認，已停用重複提交。請返回執行日誌確認工作狀態。";session.emit()}
            else throw e
        }finally{
            if(!session.finished){openingChoice=false;if(readingSsaid){readingSsaid=false;session.emit()}}
        }
    }
    private fun loadLicenses(){
        licenses=licenses?:JSONObject(session.api.get("licenses"));require(licenses!!.getJSONArray("entries").length()<=1000)
    }
    override fun load(){
        menu=JSONObject(session.api.get("menu"))
        health=menu.optJSONObject("health")?:JSONObject()
        trackAddressChange(health)
        require(menu.getJSONArray("info").length()<=256)
        choices=menu.getJSONArray("choices").modelObjects()
        for(choice in choices){
            val label=when(choice.optString("iconKey")){
                "backup-settings","restore-settings" -> "配置選項"
                else -> when(choice.optString("label")){
                    "離開腳本" -> "離開 SpeedBackup"
                    "殺死運行中腳本" -> "停止執行中的工作"
                    else -> continue
                }
            }
            choice.put("label",label)
        }
        require(choices.size<=1000&&choices.map{it.getString("id")}.distinct().size==choices.size)
        choices=choices.sortedWith(compareBy<JSONObject>{it.getString("id")=="0"}.thenBy{it.getString("id").toIntOrNull()?:Int.MAX_VALUE})
        optionCache=NativeMenuOptionCache(choices,session.catalog::groupOrder)
        val resume=choices.find{it.getString("id")==menu.optString("resume")}
        panel=if(menu.optString("page")=="settings"||resume?.optBoolean("setting")==true)2 else if(menu.optString("page")=="home")0 else 1
        group=if(panel==2)"" else resume?.let(::nativeMenuGroupKey)?:""
        val saved=session.readState()
        panel=saved.optInt("panel",panel).coerceIn(0,2)
        // Missing/non-string state must not erase the shell's resume category.
        (saved.opt("group") as? String)?.let{savedGroup->
            // Migrate old label-based state once; new state survives translation changes.
            nativeMenuRestoreGroup(choices,savedGroup)?.let{group=it}
        }
        theme=saved.optBoolean("theme")&&panel==2
        wallpaper=saved.optBoolean("wallpaper")&&panel==2
        legal=saved.optString("legal").takeIf{panel==2&&it in setOf("about","licenses","thanks","daemons")}.orEmpty()
        // These controller menus have exactly two flat choices, even if an
        // older saved document supplied a group or a settings subpage.
        if(menu.optString("navBranch") in setOf("diagnostics","manage")){
            panel=1;group="";theme=false;wallpaper=false;legal=""
        }
        val returningFromSchedulePick=menu.optBoolean("idleMain")&&NativeSession.pickingForSchedule
        if(returningFromSchedulePick){
            scheduleForm=NativeSession.schedulePickerForm?.let(::JSONObject)
            scheduleEditId=scheduleForm?.optString("editId").orEmpty()
            NativeSession.schedulePickerForm=null
        }
        menu.optJSONObject("schedule")?.let{scheduleData=it;scheduleRev++}
        scheduleChoiceId=choices.firstOrNull{isScheduleLabel(it.getString("label"))}?.getString("id").orEmpty()
        if(returningFromSchedulePick){panel=1;group=""}
        scheduleOpen=(saved.optBoolean("schedule")||returningFromSchedulePick)&&panel==1&&scheduleChoiceId.isNotEmpty()&&menu.optBoolean("idleMain")
        if(scheduleOpen && scheduleEditId.isNotEmpty()){
            try{scheduleData=JSONObject(session.api.post("schedule-pick",scheduleEditId));scheduleRev++}
            catch(e:Exception){scheduleError=e.message.orEmpty()}
        }else if(scheduleOpen)refreshSchedule()
        if(legal=="licenses")loadLicenses()
        text=saved.optString("text").take(2048)
        picked.addAll((saved.optJSONArray("picked")?:JSONArray()).strings().filter{id->id!="0"&&choices.any{it.getString("id")==id}})
        if(menu.optBoolean("confirm")&&picked.size>1)picked.clear()
        if(menu.optBoolean("restorePicker") && localMode()){
            choices.firstOrNull{it.optString("remote")=="local"}?.let{item->
                panel=1;group="";emptyRestore=true
                pickDestination(JSONObject(session.api.get("backup-location")),item.getString("id"))
            }
        }
        // start() emits the first loading model before worker results can apply.
        if(menu.optString("title") in setOf("日誌","日志"))readLog(preferMain=true)
        if(panel==1&&menu.optBoolean("idleMain"))loadBackupStats()
    }
    private fun choose(id:String,targetKey:String=""){
        if(session.finished||submissionBlocked)return
        require(id.split(' ').all{value->choices.any{it.getString("id")==value}})
        if(id.split(' ').any{v->choices.any{it.getString("id")==v&&(hidden(it)||blocked(it))}}){session.status="遠端尚未連線，請檢查設定或點選連線狀態重新驗證。";session.emit();return}
        val item=choices.find { it.optString("id")==id }
        val backup=item?.optString("remote")=="backup" && item.optString("groupId")=="backup"
        val download=!localMode() && item?.optString("iconKey")=="download-restore"
        if(!menu.optBoolean("healthLocal") && (backup || download)){
            val choice=JSONObject(session.api.get("backup-location"))
            val needsDirectory=localMode() || download || choice.optBoolean("keepLocal")
            if(needsDirectory && choice.has("destination") && choice.optString("destination").isEmpty()){
                pickDestination(choice,id);return
            }
        }
        submit("choose",id,targetKey)
    }
    private fun cancel(){
        if(submissionBlocked){session.exit();return}
        if(session.finished)return
        val reply=session.api.post("cancel","")
        if(menu.optBoolean("idleMain")){
            stopHealth()
            session.finish(reply,exitImmediately=true)
        }else session.finish(reply,returning=awaitHostNavigationAfterFinish)
    }
    private fun footerReturn()=menu.getJSONArray("info").length()==0&&!menu.optBoolean("input")&&!menu.optBoolean("multi")&&!menu.optBoolean("confirm")&&!menu.optBoolean("powerCountdown")&&choices.any(::nativeMenuBackChoice)
    private fun returnButton()=controls.button("menu:return",if(group.isNotEmpty())"返回功能分類" else choices.find{it.getString("id")=="0"}?.getString("label")?:"取消"){back()}.put("backNavigation",true)
    private fun optionNodes(displayGroup:String=group,controls:NativeControls=this.controls):List<JSONObject>{
        if(menu.optBoolean("preparing"))return listOf(controls.node("preparing","loading","正在同步最新清單，保留既有勾選與註釋。").put("indicator","orbit"))
        val index=optionCache.get(localMode(),::hidden)
        val options=index.options
        val groups=index.groups
        val localRestore=if(localMode() && !menu.optBoolean("healthLocal"))
            index.byKey["id:restore"]?.items?.singleOrNull()?.takeIf{it.optString("remote")=="local"}
        else null

        if(groups.isNotEmpty() && displayGroup.isEmpty()){
            fun actionButton(item:JSONObject):JSONObject {
                val id=item.getString("id")
                val label=item.getString("label")
                val isSchedule=isScheduleLabel(label)
                if(isSchedule){
                    scheduleChoiceId=id
                    val s=menu.optJSONObject("schedule")?:scheduleData.takeIf{it.length()>0}
                    val displayLabel=if(NativeLanguage.get()=="zh-Hans")"定时备份" else "排程備份"
                    return controls.button("choice:$id",displayLabel,blocked(item)){
                        scheduleForm=null;scheduleEditId="";scheduleOpen=true;scheduleError="";scheduleStatus="";refreshSchedule();session.emit()
                    }.put("navigation",true).put("iconKey","schedule").put("subtitle",scheduleSummaryText(s))
                }
                val manage=item.optString("source")=="manage"
                val target=if(manage)health.optString("targetKey").takeIf{it.length==64 && it.all{c->c in '0'..'9' || c in 'a'..'f'}}.orEmpty() else ""
                val key=if(manage)"choice:$id:$target" else "choice:$id"
                val button=controls.button(key,label,blocked(item)||(manage && target.isEmpty())){choose(id,target)}.put("navigation",true)
                if(manage) {
                    val subtitle=when {
                        target.isEmpty() -> "目前無法取得備份位置"
                        localMode() -> "選取要刪除的應用備份"
                        health.optString("status")=="ready" -> "刪除應用備份或更新圖示"
                        health.optString("status")=="checking" -> "正在驗證連線"
                        else -> "連線無法使用"
                    }
                    button.put("iconKey","list_location").put("usesBackupSource",true).put("subtitle",subtitle)
                }
                return button
            }
            val ungrouped=index.ungrouped.filter{it.getString("id")!="0"}
            val scheduleItems=ungrouped.filter{isScheduleLabel(it.getString("label"))}
            val regularUngrouped=ungrouped.filterNot{isScheduleLabel(it.getString("label"))}
            return regularUngrouped.map(::actionButton)+groups.flatMap{g->
                if(g.key=="id:restore" && localRestoreParent())g.items.map(::actionButton)
                else if(g.key=="id:restore" && localRestore!=null)listOf(actionButton(localRestore).put("label","恢復"))
                else listOf(controls.button("group:${g.key}",g.label,g.items.all{blocked(it)} && !(checkingRemote() && g.key=="id:backup")){group=g.key;session.emit()}.put("navigation",true))
            }+scheduleItems.map(::actionButton)
        }
        if(menu.optBoolean("input"))return listOf(controls.input("menu:input",menu.getString("title"),text){text=it},controls.button("menu:submit","確認",session.finished){require(text.length<=2048&&!text.any{it<' '});submit("input",text)}.put("primary",true))
        val nodes=mutableListOf<JSONObject>()
        if(displayGroup.isNotEmpty()&&menu.getJSONArray("info").length()==0)nodes+=controls.node("group:heading","heading",index.byKey.getValue(displayGroup).label)
        val selectable=menu.optBoolean("multi")||menu.optBoolean("confirm")
        val duplicateResult=menu.getJSONArray("info").length()==0&&!selectable&&options.size==2&&options[0].getString("label")==options[1].getString("label")
        if(!duplicateResult)for(item in if(displayGroup.isEmpty())options else index.byKey.getValue(displayGroup).items){
            val id=item.getString("id")
            if(id=="0"&&(groups.isNotEmpty()||footerReturn()))continue
            val mayWait=!selectable && id!="0" && canWait(item)
            nodes+=controls.button("choice:$id",item.getString("label"),blocked(item)&&!mayWait){
                if(mayWait && canWait(item))waitForBackup(id)
                else if(selectable&&id!="0"){
                    if(menu.optBoolean("confirm")){picked.clear();picked.add(id)}else if(!picked.remove(id))picked.add(id)
                    session.emit()
                }else choose(id)
            }.put("literalLabel",setPicker()&&id!="0").put("selected",id in picked).put("navigation",!selectable&&id!="0")
        }
        if(selectable)nodes+=controls.button("menu:submit","確認所選項目",session.finished){if(picked.isEmpty()){session.status="請先點選項目，再確認。";session.emit()}else choose(picked.joinToString(" "))}.put("primary",true)
        return nodes
    }
    private fun appearanceNodes():List<JSONObject>{
        val logChoices=choices.filter{it.optBoolean("setting")&&it.optString("iconKey").ifEmpty{session.catalog.settingIconKey(it.getString("label"))}=="logs"}
        val nodes=choices.filter{it.optBoolean("setting")&&it !in logChoices}.map{item->controls.button("choice:${item.getString("id")}",item.getString("label"),blocked(item)){choose(item.getString("id"))}.put("navigation",true).put("iconKey",item.optString("iconKey"))}.toMutableList()
        fun setting(key:String,label:String,options:List<Pair<String,String>>){nodes+=controls.select("appearance:$key",label,session.appearance.values[key]?:"",options){value->
            if(session.status.isNotEmpty()){session.status="";session.emit()}
            try {session.api.post(key,if(key=="appearance")value+"\tfull" else value);session.appearance.values[key]=value;session.status=""}
            catch(e:Exception){session.status="儲存失敗：${e.message}"}
            session.emit()
        }.put("iconKey",if(key=="miuix-monet")"monet" else key)}
        nodes+=controls.button("wallpaper:settings","壁紙"){wallpaper=true;session.emit()}.put("navigation",true).put("iconKey","wallpaper")
        setting("style","介面風格",listOf("miuix" to "Miuix","material" to "Material"))
        setting("language","介面語言",listOf("zh-Hant" to "繁體中文","zh-Hans" to "简体中文"))
        setting("appearance","外觀",listOf("system" to "跟隨系統","light" to "淺色","dark" to "深色","space" to "星空","night" to "夜空","crimson" to "Crimson ASCII Eye"))
        if(session.appearance.values["style"]=="material") {
            setting("material-palette","調色盤風格",NativeMaterialColors.styles.map{it to it})
            val palette=session.appearance.values["material-palette"]?:"TonalSpot"
            val specs=NativeMaterialColors.specs(palette)
            val effective=NativeMaterialColors.effectiveSpec(palette,session.appearance.values["material-spec"]?:"SPEC_2025")
            nodes+=controls.select("appearance:material-spec","色彩規格",effective,specs.map{it to it.removePrefix("SPEC_")}){value->
                if(session.status.isNotEmpty()){session.status="";session.emit()}
                try{session.api.post("material-spec",value);session.appearance.values["material-spec"]=value;session.status=""}
                catch(e:Exception){session.status="儲存失敗：${e.message}"}
                session.emit()
            }.put("iconKey","material-spec")
        }
        setting("scale","顯示大小",listOf(80,90,100,110,120,130).map{it.toString() to "$it%"})
        setting("font-adaptive","字體自適應",listOf("on" to "開啟","off" to "關閉"))
        nodes+=controls.select("foreground-keep-screen-on","前景不息屏",if(session.foregroundKeepScreenOnEnabled())"on" else "off",listOf("on" to "開啟","off" to "關閉")){
            session.setForegroundKeepScreenOn(it=="on")
        }.put("iconKey","setDisplayPowerMode").put("description","備份或恢復執行時，若 SpeedBackup 在前景，防止螢幕自動關閉。可與亮屏偽裝同時開啟。")
        nodes+=controls.select("process-monitor","懸浮監控",if(session.processMonitorEnabled())"on" else "off",listOf("on" to "開啟","off" to "關閉")){
            session.setProcessMonitor(it=="on")
        }.put("iconKey","processor")
        nodes+=controls.select("task-overlay","任務懸浮藥丸",if(session.taskOverlayEnabled())"on" else "off",listOf("on" to "開啟","off" to "關閉")){
            session.setTaskOverlay(it=="on")
        }.put("iconKey","backup").put("description","備份或恢復切到背景時，以靈動藥丸懸浮顯示即時進度與速率。")
        if(session.liveUpdatesSupported()){
            nodes+=controls.select("live-updates","系統即時進度 (Live Updates)",if(session.liveUpdatesEnabled())"on" else "off",listOf("on" to "開啟","off" to "關閉")){
                session.setLiveUpdates(it=="on")
            }.put("iconKey","backup").put("description","Android 16+ 原生狀態列與鎖屏即時進度膠囊，無需懸浮窗權限。")
        }
        nodes+=controls.node("monitor-transparency","range","懸浮監控卡片背景透明度"){kind,value,_->
            if(kind=="value")session.setProcessMonitorTransparency(value.toInt())
        }.put("iconKey","processor").put("key","monitor-transparency")
            .put("value",session.processMonitorTransparency().toString())
            .put("min",0).put("max",100).put("step",1)
            .put("description","僅調整懸浮監控卡片背景：0% 不透明，100% 透明；文字保持清晰。關閉監控時也可儲存。")
        for((key,label) in listOf("glass-blur" to "高斯模糊","monet" to "莫奈動態配色","glass-adaptive" to "自適應玻璃亮度","glass-content" to "玻璃透視內容")) {
            if(key!="monet"||session.appearance.values["style"]=="material"||(session.appearance.values["appearance"]!="night"&&session.appearance.values["appearance"]!="space"&&session.appearance.values["appearance"]!="crimson")) {
                val preferenceKey=if(key=="monet"&&session.appearance.values["style"]!="material")"miuix-monet" else key
                setting(preferenceKey,label,listOf("on" to "開啟","off" to "關閉"))
            }
        }
        for((key,label) in listOf("glass-blur-strength" to "模糊程度","glass-transparency" to "透明度","glass-refraction" to "折射強度"))nodes+=controls.node("appearance:$key","range",label){kind,value,_->
            if(kind=="value"&&(key!="glass-blur-strength"||session.appearance.values["glass-blur"]!="off")){require(value.toInt() in 0..100);session.api.post(key,if(key=="appearance")value+"\tfull" else value);session.appearance.values[key]=value;session.emit()}
        }.put("iconKey",key).put("disabled",key=="glass-blur-strength"&&session.appearance.values["glass-blur"]=="off").put("key",key).put("value",session.appearance.values[key]).put("min",0).put("max",100).put("step",1)
        nodes+=controls.button("appearance:reset","恢復玻璃預設"){
            val changes=mapOf("glass-blur" to "on","glass-blur-strength" to "100","glass-light" to "100","glass-transparency" to "100","glass-refraction" to "100","glass-adaptive" to "off","glass-content" to "off")
            session.api.post("preferences",JSONObject(changes).toString())
            session.appearance.values.putAll(changes)
            session.emit()
        }.put("navigation",true).put("iconKey","reset")
        nodes+=controls.button("about","關於"){legal="about";session.emit()}.put("navigation",true).put("iconKey","about")
        if(menu.optBoolean("idleMain")){
            nodes+=controls.select("settings:transfer","匯出／匯入設定","export",listOf("export" to "匯出 JSON 設定","import" to "匯入設定（支援 JSON／舊版 conf）")){action->
                if(action=="export")session.exportSettings() else session.importSettings()
            }.put("value","").put("iconKey","log-export")
        }
        nodes+=logChoices.map{item->controls.button("choice:${item.getString("id")}",item.getString("label"),blocked(item)){choose(item.getString("id"))}.put("navigation",true).put("iconKey",item.optString("iconKey"))}
        val descriptions=mapOf(
            "style" to "選擇 Miuix 或 Material 介面風格。",
            "glass-content" to "讓內容延伸至底部導覽列背後；關閉可減少文字與玻璃重疊。",
            "backup-settings" to "調整備份範圍、恢復方式、儲存位置與遠端連線。",
            "restore-settings" to "調整備份範圍、恢復方式、儲存位置與遠端連線。",
            "logs" to "查看日誌等級，匯出完整工作階段的除錯包。",
            "log-export" to "匯出目前 JSON 設定，或從檔案管理器匯入 JSON／舊版 .conf 並自動轉換。",
            "wallpaper" to "選擇程式背景，調整透明度、模糊與壓暗。",
            "language" to "切換繁體中文或簡體中文，儲存後立即更新介面。",
            "appearance" to "選擇淺色、深色、跟隨系統或動態背景。",
            "scale" to "調整文字與介面控制項的顯示比例。",
            "font-adaptive" to "依壁紙明暗調整壁紙上的文字；卡片、彈窗與按鈕維持所選外觀的字色。",
            "glass-blur" to "讓介面卡片與玻璃元件後方的背景柔化。",
            "monet" to "使用系統壁紙衍生的主題配色。",
            "glass-adaptive" to "依背景亮度調整玻璃顏色與文字對比。",
            "glass-blur-strength" to "調整背景柔化強度，需先開啟高斯模糊。",
            "glass-light" to "調整背景光線穿透玻璃的程度。",
            "glass-transparency" to "調整玻璃元件的透明程度。",
            "glass-refraction" to "調整液態玻璃對背景的折射效果。",
            "reset" to "將模糊、透明與折射還原為預設值。",
            "about" to "查看鳴謝、開源許可與專案資訊。")
        for(node in nodes){
            val key=node.optString("iconKey").ifEmpty{session.catalog.settingIconKey(node.getString("label"))}
            descriptions[key]?.let{node.put("description",it)}
            if(key.isNotEmpty())node.put("iconKey",key)
        }
        fun category(node:JSONObject):String {
            val key=node.optString("iconKey")
            return when {
                key=="style"->"style"
                key=="language"->"language"
                node.optString("id")==controls.id("foreground-keep-screen-on")->"screen"
                key=="processor" || node.optString("id")==controls.id("task-overlay") || node.optString("id")==controls.id("live-updates") -> "monitor"
                key in setOf("about","logs")->"about"
                key=="log-export"->"backup"
                node.optString("id") in choices.filter{it.optBoolean("setting")}.map{controls.id("choice:${it.getString("id")}")}->"backup"
                else->"theme"
            }
        }
        val selected=nodes.filter{(category(it)=="theme")==theme}.toMutableList()
        if(!theme){
            val entry=controls.button("theme:open","主題"){theme=true;panel=2;session.emit()}
                .put("navigation",true).put("iconKey","appearance").put("cardGroup","style")
                .put("description","調整外觀、配色與液態玻璃效果。")
            val index=selected.indexOfFirst{it.optString("iconKey")=="style"}
            selected.add(if(index<0)0 else index+1,entry)
        }
        for(node in selected)if(!node.has("cardGroup")){
            val category=category(node)
            val key=node.optString("iconKey")
            node.put("cardGroup",if(category!="theme")category else when {
                key=="wallpaper"->"wallpaper"
                key.startsWith("glass")||key=="reset"->"glass"
                key in setOf("scale","font-adaptive")->"scale"
                else->"colors"
            })
        }
        return selected
    }
    private fun info():JSONArray {
        val hardware=setOf("brand","model","processor","memory","storage","os","android")
        val versions=setOf("script-version","manager","busybox-version","busybox-path","script-path","author","support")
        val rows=menu.getJSONArray("info").modelObjects()
        fun identity(row:JSONObject)=row.optString("id").ifEmpty{session.catalog.homeIconKey(row.getString("key"))}
        return arr(listOf("裝置資訊","執行環境","版本與路徑").mapIndexedNotNull{index,title->
            val selected=rows.filter{r->val id=identity(r);when(index){0->id in hardware;2->id in versions;else->id !in hardware&&id !in versions}}
            if(selected.isEmpty()&&index!=1)null else obj("title" to title,"appRootAuthorization" to (index==1),"rows" to arr(selected.map{r->
                val key=r.getString("key");val value=r.getString("value")
                val id=identity(r)
                obj("label" to when(id){"script-version"->"後端版本";"script-path"->"後端路徑";else->key},"value" to value,"iconKey" to if(id=="os")"android" else id).also { if(id in setOf("model","storage-namespace","uptime","sleep") || value=="未知") it.put("translateValue",true) }
            }))
        })
    }
    override fun render(model:JSONObject){
        if(openingChoice)model.put("openingChoice",true)
        if(readingSsaid)model.put("readingSsaid",true)
        destinationPicker?.let {
            val menuBackRoute=if(it.returnsToEditor()){
                if(menu.getJSONArray("info").length()==0) if(setPicker()) "local-restore:sets" else "submenu:${session.epoch}:$group"
                else menuRoute(if(wallpaper)"wallpaper" else if(theme)"theme" else "$legal:${routeGroup()}")
            } else ""
            model.put("picker",it.model().apply{if(optBoolean("filtered")){
                    val settledEmpty=getJSONArray("entries").length()==0 && !optBoolean("loading") && isNull("next") && optString("error").isEmpty()
                    put("title",if(settledEmpty)missingSource.ifEmpty{"此目錄尚無備份"} else "選擇備份資料夾")
                }}.put("selectionHint",session.catalog.text(if(missingSource.isNotEmpty())"請選擇含有所需資料的資料夾，確認後繼續操作" else if(emptyRestore)"請選擇含有備份資料的資料夾" else "確認後儲存本地備份目錄",session.appearance.values["language"]?:"zh-Hant"))).put("sectionRoute","picker:${it.identity}").put("backRoute",menuBackRoute).put("returnToMenu",false)
            return
        }
        if(scheduleOpen && menu.optBoolean("idleMain")){
            val schedPayload=JSONObject(if(scheduleData.length()>0) scheduleData.toString() else "{}")
                .put("rev",scheduleRev)
                .put("saving",scheduleSaving)
                .put("error",scheduleError)
                .put("status",scheduleStatus)
                .put("unsavedList",scheduleEditId.isNotEmpty())
            scheduleForm?.let { form -> for(key in listOf("enabled","time","charge","minimum","deferActive")) if(form.has(key)) schedPayload.put(key,form.get(key)) }
            model.put("schedule",schedPayload)
                .put("sectionRoute","menu:schedule")
                .put("backRoute",menuRoute(":${routeGroup()}"))
                .put("returnToMenu",false)
            return
        }
        renderContent(model)
        val locationDialog=locationChoice?.let{choice->
            if(chooseProtocol){
                val nodes=mutableListOf(controls.node("location:protocol","heading","選擇遠端備份方式"))
                for(protocol in listOf("SMB","WebDAV"))nodes+=controls.button("location:discover:$protocol",protocol){
                    locationChoice=null;chooseProtocol=false
                    connectionPrompt.setup(protocol){
                        clearBackupStats();stopHealth();session.finish("設定已儲存，正在重新載入選單")
                    }
                }
                nodes+=controls.button("location:protocol-back","返回"){chooseProtocol=false;session.emit()}
                return@let obj("id" to controls.bind("location:protocol-dialog"){_,_,_->chooseProtocol=false;session.emit()},"nodes" to arr(nodes))
            }
            val nodes=mutableListOf(controls.node("location:title","heading","備份與恢復位置"))
            for((value,label) in listOf("local" to "本地備份","remote" to "遠端備份"))nodes+=controls.button("location:$value",if(!localRestoreParent() && choice.optString("value")==value)"✓ $label" else label){saveLocation(value)}.put("primary",choice.optString("value")==value)
            val destination=choice.optString("destination")
            if(choice.has("destination")){
                if(destination.isNotEmpty()) nodes+=controls.node("location:destination","text",destination).put("literalLabel",true)
                nodes+=controls.button("location:change-directory","更改本地目錄"){pickDestination(choice)}
            }
            choice.optJSONObject("sets")?.let{sets->
                val names=sets.getJSONArray("names").strings()
                val count=sets.getInt("count")
                val summary=if(count==0)"此目錄尚無備份" else "找到 ${count} 份備份"
                nodes+=controls.node("location:sets","text",summary)
                if(names.isNotEmpty())nodes+=controls.node("location:names","text",names.joinToString("\n"){name->if(name==".") destination.trimEnd('/').substringAfterLast('/').ifEmpty{"/"} else name}).put("literalLabel",true)
            }
            if(locationError.isNotEmpty())nodes+=controls.node("location:error","text",locationError)
            nodes+=controls.button("location:cancel","取消"){locationChoice=null;session.emit()}
            obj("id" to controls.bind("location:dialog"){kind,_,_->if(kind in setOf("dismiss","cancel")){locationChoice=null;session.emit()}},"nodes" to arr(nodes))
        }
        (locationDialog?:connectionPrompt.model())?.let{dialog->
            val screen=model.optJSONObject("screen")
            if(screen!=null)screen.put("dialog",dialog)
            else model.put("overlay",controls.screen("connection-prompt","",emptyList(),emptyList()).put("dialogOnly",true).put("dialog",dialog))
            model.put("backRoute","").put("returnToMenu",false)
        }
    }
    // Only Functions and standalone submenus display a group. Home and Settings
    // retain the tab selection but must match a newly reconstructed parent.
    private fun routeGroup()=if(panel==1 || menu.getJSONArray("info").length()==0)group else ""
    private fun menuRoute(suffix:String)=(if(localRestoreParent()) "local-restore:" else "menu:")+suffix
    private fun setPicker()=menu.optString("localRestore")=="sets"
    private fun renderContent(model:JSONObject){
        // Resolve a resumed category before publishing route/backRoute. Otherwise
        // returning from restore can animate through an obsolete restore submenu.
        if(group.isNotEmpty()){
            val current=optionCache.get(localMode(),::hidden).byKey[group]
            if(current==null || (group=="id:restore" && (localRestoreParent() ||
                (localMode() && !menu.optBoolean("healthLocal") && current.items.singleOrNull()?.optString("remote")=="local"))))group=""
        }
        remember()
        // Only advertise destinations which Back actually selects, not visit history.
        val destination=when {
            submissionBlocked->""
            wallpaper->if(theme)menuRoute("theme") else menuRoute(":${routeGroup()}")
            theme->menuRoute(":${routeGroup()}")
            legal in setOf("licenses","thanks","daemons")->menuRoute("about:${routeGroup()}")
            legal.isNotEmpty()->menuRoute(":${routeGroup()}")
            group.isNotEmpty()&&(menu.getJSONArray("info").length()==0||panel==1)->if(menu.getJSONArray("info").length()==0)"submenu:${session.epoch}:" else menuRoute(":")
            setPicker()->"menu::"
            localRestoreParent()&&backPanel()==null->if(menu.optString("localRestore")=="from-sets") "local-restore:sets" else "menu::"
            else->""
        }
        model.put("backRoute",destination)
        // Only the managed ordinary submenu cancel/return contract hands back to
        // the main menu. Older menu servers mark their timed prompts with skipAfter.
        model.put("returnToMenu",menu.optBoolean("managed")&&menu.getJSONArray("info").length()==0&&
            group.isEmpty()&&legal.isEmpty()&&!wallpaper&&!theme&&!submissionBlocked&&
            !menu.optBoolean("input")&&!menu.optBoolean("multi")&&!menu.optBoolean("confirm")&&
            !menu.optBoolean("powerCountdown")&&!menu.optBoolean("skipAfter")&&!menu.optBoolean("preparing"))
        if(menu.optString("title") in setOf("日誌","日志")){
            val nodes=mutableListOf<JSONObject>()
            val filters=mutableListOf<JSONObject>()
            filters+=controls.group("logs:category:row","setting",listOf(controls.select("logs:category","日誌來源",logCategory,listOf("own" to "運行日誌","system" to "系統日誌")){logCategory=it;logLevel="ALL";selectLogFiles();readLog();session.emit()}),"日誌來源").put("iconKey","log-source").put("detail","工作輸出與系統診斷分開查看；系統只收集與 SpeedBackup 相關的紀錄。").put("translateDetail",true)
            filters+=controls.group("logs:source:row","setting",listOf(controls.select("logs:source","工作階段",logSource,listOf("" to "目前工作階段")+logSources.map{it.getString("id") to (java.text.SimpleDateFormat("MM-dd HH:mm:ss",java.util.Locale.getDefault()).format(java.util.Date(it.optLong("modified")*1000))+" · "+(it.optLong("bytes")/1024)+" KB")}){
                logSource=it;logFilePage=0;allLogFiles=emptyList();logFiles=emptyList();logFile="";readLog(preferMain=true);session.emit()
            }),"工作階段").put("iconKey","log-session").put("detail","查看目前日誌或保留的歷史除錯包").put("translateDetail",true)
            if(logFiles.isNotEmpty())filters+=controls.group("logs:file:row","setting",listOf(controls.select("logs:file","日誌檔案",logFile,logFiles.drop(logFilePage*256).take(256).map{it to it}){logFile=it;readLog();session.emit()}.apply{getJSONArray("options").modelObjects().forEach{it.put("literalLabel",true)}}),"日誌檔案").put("iconKey","logs").put("detail",if(logCategory=="system")"查看開啟頁面時收集的相關系統快照；ANR 與崩潰報告不套用等級篩選。" else "選擇這個工作階段的記錄檔").put("translateDetail",true)
            if(logCategory=="system"&&!logFile.contains("anr-")&&!logFile.contains("tombstone-"))filters+=controls.group("logs:level:row","setting",listOf(controls.select("logs:level","日誌等級",logLevel,listOf("ALL" to "全部","ERROR" to "ERROR","WARN" to "WARN","INFO" to "INFO","DEBUG" to "DEBUG","OTHER" to "未分類")+(if(logCategory=="system")listOf("VERBOSE" to "VERBOSE","FATAL" to "FATAL")else emptyList())){logLevel=it;readLog();session.emit()}),"日誌等級").put("iconKey","log-level").put("detail","只篩選畫面顯示，不影響匯出內容").put("translateDetail",true)
            if(logFiles.size>256)nodes+=controls.group("logs:file-pages","log-actions",listOf(
                controls.button("logs:file-prev","上一頁檔案",logFilePage==0){logFilePage--;session.emit()},
                controls.button("logs:file-next","下一頁檔案",(logFilePage+1)*256>=logFiles.size){logFilePage++;session.emit()}))
            val refresh=controls.button("logs:refresh","重新整理"){readLog();session.emit()}
            val export=controls.select("logs:export-menu","匯出／傳送日誌","export",listOf("export" to "匯出整包日誌","share" to "傳送整包日誌")){action->if(action=="share")session.shareDiagnostics(logSource) else session.exportDiagnostics(logSource)}.put("value","").put("disabled",session.sharingDiagnostics)
            filters+=controls.group("logs:export:row","setting",listOf(export),"匯出／傳送日誌").put("iconKey","log-export").put("detail","保存整包日誌，或選擇應用程式傳送。").put("translateDetail",true)
            nodes.add(0,controls.group("logs:filters","settings-section",filters))
            val logInfoNodes=mutableListOf<JSONObject>()
            logInfoNodes+=controls.node("logs:scope","text",if(logLimited)"畫面顯示近期記錄；匯出包含完整工作階段，不受等級篩選影響。" else "篩選僅影響畫面；匯出包含完整工作階段。").put("muted",true)
            if(logLoading)logInfoNodes+=controls.node("logs:loading","loading","正在載入日誌…")
            if(logError.isNotEmpty())logInfoNodes+=controls.node("logs:error","text",logError)
            if(logEmpty)logInfoNodes+=controls.node("logs:empty","text",if(logCategory=="system"&&(logFiles.isEmpty()||logFileEmpty))"此範圍未收集到 SpeedBackup 相關的系統紀錄" else if(logFiles.isEmpty())"目前沒有可讀取的日誌檔案。" else if(logFileEmpty)"這個日誌檔案目前為空。" else "此等級沒有記錄，可切換「全部」查看。沒有明確等級的舊日誌列在「未分類」。")
            if(logInfoNodes.isNotEmpty())nodes+=controls.group("logs:status:card","log-content",logInfoNodes)
            for(range in logRecordChunks){
                nodes+=controls.group("logs:content:${range.first}","log-content",
                    range.map{i->val row=logRecords[i];controls.node("logs:line:$i","log",row.getString("text"))})
            }
            model.put("sectionRoute","menu:logs").put("screen",controls.screen("menu:logs","日誌",nodes,listOf(refresh,returnButton()),session.status))
            return
        }
        // Shell subpages open a new HTTP menu; retain the main viewport for this run/config.
        menu.optString("viewportScope").takeIf{it.isNotEmpty()}?.let{model.put("resumeSession","menu:"+it)}
        model.put("sectionRoute",menuRoute(if(wallpaper)"wallpaper" else if(theme)"theme" else "$legal:${routeGroup()}"))
        if(wallpaper){
            val system=controls.button("wallpaper:system","使用系統壁紙"){session.importSystemWallpaper()}
            model.put("screen",controls.screen("menu:wallpaper","壁紙",emptyList(),listOf(controls.button("wallpaper:return","返回設定"){back()}),"","匯入圖片，或使用目前的系統壁紙。").put("wallpaperSystem",system.getString("id")))
            return
        }
        if(legal.isNotEmpty()){renderLegal(model);return}
        // One-shot submenu documents must not overwrite the main menu's menu::
        // snapshot. Their session key is stable for this document's whole lifetime.
        if(menu.getJSONArray("info").length()==0){
            val branch=menu.optString("navBranch")
            val route=when{
                setPicker()->"local-restore:sets"
                group.isEmpty()&&(branch=="diagnostics"||branch=="manage")->"branch:$branch"
                else->"submenu:${session.epoch}:$group"
            }
            model.put("sectionRoute",route)
        }
        if(menu.optBoolean("powerCountdown")){
            val actions=controls.group("power:actions","row",listOf(
                controls.button("power:cancel","取消",session.finished){cancel()},
                controls.button("power:send","送出",session.finished||submissionBlocked){choose("1")}.put("primary",true)
            )).put("dialogAction",true)
            val dialogNodes=listOfNotNull(
                controls.node("power:title","heading",menu.getString("title")).put("trailingNumber",((remaining+999)/1000).toString()),
                controls.node("power:hint","text","熄屏或切到背景仍會倒數，到期自動送出關機請求；可按取消停止。"),
                controls.node("power:status","text",session.status).takeIf{session.status.isNotBlank()},
                actions
            )
            model.put("backRoute","").put("returnToMenu",false)
                .put("screen",controls.screen("power-countdown","",emptyList(),emptyList())
                    .put("dialogOnly",true)
                    .put("dialog",obj("id" to controls.id("power:dialog"),"buttonOnly" to true,"nodes" to arr(dialogNodes))))
            return
        }
        if(menu.optBoolean("prompt")){
            val nodes=mutableListOf(controls.node("prompt:title","heading",menu.getString("title")))
            menu.optString("description").takeIf{it.isNotBlank()}?.let{description->
                nodes+=controls.node("prompt:description","text",description).put("literalLabel",description.startsWith('/'))
            }
            if(session.status.isNotBlank())nodes+=controls.node("prompt:status","text",session.status)
            val options=optionNodes().toMutableList()
            val zero=choices.find{it.getString("id")=="0"}
            val cancel=controls.button("prompt:cancel",zero?.getString("label")?:"取消",session.finished){if(zero!=null&&!menu.optBoolean("input"))choose("0") else cancel()}
            options.removeAll{it.optString("id")==controls.id("choice:0")}
            if(menu.optBoolean("preparing")){
                nodes+=options
                nodes+=controls.group("prompt:actions","row",listOf(cancel)).put("dialogAction",true)
            }else if(menu.optBoolean("input")||menu.optBoolean("multi")||menu.optBoolean("confirm")){
                val submit=options.lastOrNull{it.optString("id")==controls.id("menu:submit")}
                if(submit!=null)options.remove(submit)
                nodes+=options
                nodes+=controls.group("prompt:actions","row",listOfNotNull(cancel,submit)).put("dialogAction",true)
            }else if(options.size<=1){
                nodes+=controls.group("prompt:actions","row",listOf(cancel)+options.map{it.put("navigation",false).put("primary",true)}).put("dialogAction",true)
            }else{
                nodes+=options.map{it.put("navigation",false)}
                nodes+=controls.group("prompt:actions","row",listOf(cancel)).put("dialogAction",true)
            }
            model.put("backRoute","").put("returnToMenu",false).put("prompt",true)
                .put("screen",controls.screen("prompt","",emptyList(),emptyList()).put("dialogOnly",true)
                    .put("dialog",obj("id" to controls.id("prompt:dialog"),"buttonOnly" to true,"nodes" to arr(nodes))))
            return
        }
        val nodes=optionNodes()
        if(menu.getJSONArray("info").length()>0&&!menu.optBoolean("input")&&!menu.optBoolean("multi")&&!menu.optBoolean("confirm")){
            val statsObj=if(menu.optBoolean("idleMain")&&!theme&&group.isEmpty()&&!localRestoreParent()){
                val refreshId=if(backupStatsAllowed())controls.button("backup-stats:refresh","重新整理"){loadBackupStats(true)}.getString("id") else ""
                val selectId=if(canSwitchLocation())controls.button("backup-stats:select","選擇備份位置"){openLocation()}.getString("id") else ""
                backupStatsState.renderCard(health,localMode(),backupStatsAllowed(),refreshId,selectId)
            } else JSONObject()
            model.put("menu",obj("title" to "SpeedBackup","eyebrow" to "","subtitle" to "快速安全的資料管理","status" to session.status,"cancel" to "離開","info" to info(),"choices" to arr(if(group.isNotEmpty()||localRestoreParent())listOf(returnButton())+nodes else nodes),"appearance" to arr(appearanceNodes()),"themePage" to theme,"themeBack" to (if(theme)controls.button("theme:return","返回設定"){back()} else JSONObject()),"revision" to revision,"connection" to if(menu.optBoolean("healthEnabled"))healthModel() else JSONObject(),"backupStats" to statsObj))
            // A resumed category may be the first document in this Activity.
            // Supply its real parent content even before the functions page is visited.
            if(panel==1 && group.isNotEmpty() && destination=="menu::" && !localRestoreParent()){
                val previewControls=NativeControls()
                model.put("functionsPreview",obj(
                    "choices" to arr(optionNodes("",previewControls)),
                    "backupStats" to if(menu.optBoolean("idleMain"))
                        backupStatsState.renderCard(health,localMode(),backupStatsAllowed(),"")
                        else JSONObject()))
            }
            if(group.isNotEmpty())model.getJSONObject("menu").put("actionGroup",obj("label" to optionCache.get(localMode(),::hidden).byKey.getValue(group).label))
            if(group.isEmpty() && localRestoreParent())model.getJSONObject("menu").put("actionGroup",obj("label" to "恢復"))
            if(theme){
                model.getJSONObject("menu").put("title","主題").put("subtitle","").put("connection",JSONObject())
            } else {
                addressChangeNotice?.let { model.getJSONObject("menu").put("addressChangeNotice",it) }
            }
            // The document stack and the tab pager have different parents.
            // Settings is a root document. Back still selects Functions (panel 1)
            // with its remembered group, even when that group was the first page.
            val documentRoot=routeGroup().isEmpty()&&!theme&&!localRestoreParent()
            model.put("navigationRoot",documentRoot).put("backPanel",backPanel()?:-1)
            model.put("tabs",!theme).put("selected",panel).put("buttons",arr((if(theme)emptyList() else listOf("nav-home" to "首頁","nav-actions" to "功能","nav-style" to "設定","cancel" to "離開")).map{obj("id" to it.first,"label" to it.second,"disabled" to session.finished)}))
        }else{
            val hint=if(menu.optBoolean("powerCountdown")&&!session.finished)"剩餘 ${(remaining+999)/1000} 秒；熄屏或切到背景仍會繼續倒數。" else session.status
            model.put("screen",controls.screen("menu:$group",menu.getString("title"),if(!menu.optBoolean("input")&&!menu.optBoolean("multi")&&!menu.optBoolean("confirm")&&!menu.optBoolean("powerCountdown"))actionRows(nodes,"menu:$group") else nodes,listOf(returnButton()),hint,menu.optString("description")))
        }
    }
    /** Group ordinary menu actions without changing callbacks or selection screens. */
    private fun actionRows(nodes:List<JSONObject>,key:String):List<JSONObject>{
        val spacious=key.startsWith("menu:")&&nodes.size in 1..6&&nodes.all{it.optString("kind")=="button"}
        val result=mutableListOf<JSONObject>()
        val rows=mutableListOf<JSONObject>()
        var section=0
        fun flush(){if(rows.isNotEmpty()){result+=controls.group("$key:section:${section++}","settings-section",rows.toList());rows.clear()}}
        for(node in nodes){
            if(node.optString("kind")=="button"&&!node.optBoolean("primary")&&!node.optBoolean("selected")){
                node.put("navigation",true)
                rows+=controls.group("$key:row:${node.getString("id")}","setting",listOf(node),node.getString("label")).put("detail","").put("spacious",spacious).put("iconKey",node.optString("iconKey").ifEmpty{session.catalog.settingIconKey(node.getString("label")).ifEmpty{if(setPicker())"Output_path" else ""}})
            }else{flush();result+=node}
        }
        flush();return result
    }
    private fun renderLegal(model:JSONObject){
        val nodes=mutableListOf<JSONObject>()
        if(legal=="thanks"){
            nodes+=controls.node("thanks:h1acker","contributor","h1jacker").put("detail","提供自動發現 WebDAV 方案，以及早期各種構建支持").put("translateDetail",true).put("avatar","h1acker")
            nodes+=controls.node("thanks:xayah","contributor","XayahSuSuSu").put("detail","數據備份 App 作者，提供 SELinux context 與腳本早期 Dex 支持").put("translateDetail",true).put("avatar","xayah")
            nodes+=controls.node("thanks:skkk","contributor","skkk-10p").put("detail","提供早期 native static 支持").put("translateDetail",true).put("avatar","skkk")
            nodes+=controls.node("thanks:rainy","contributor","雨季少年").put("detail","提供早期 Samba 構建與伺服器支持，遠端備份思路發起者").put("translateDetail",true).put("avatar","rainy")
        }else if(legal=="about"){
            nodes+=controls.button("daemon-status","Daemon 狀態"){legal="daemons";if(menu.optBoolean("healthEnabled")){if(healthTransport==null)startHealth() else refreshHealth()};if(menu.optBoolean("idleMain"))refreshSchedule();session.emit()}.put("navigation",true).put("iconKey","daemon")
            nodes+=controls.button("thanks","鳴謝"){legal="thanks";session.emit()}.put("navigation",true).put("iconKey","credits")
            nodes+=controls.button("licenses","開源許可"){loadLicenses();legal="licenses";session.emit()}.put("navigation",true).put("iconKey","licenses")
            nodes+=controls.button("source","檢視原始碼"){session.openLink(projectUrl)}.put("navigation",true).put("iconKey","source")
            nodes+=controls.button("community","QQ 群組 976613477"){session.openLink(session.catalog.communityUrl)}.put("navigation",true).put("iconKey","community")
        }else if(legal=="daemons"){
            val schedStatus=menu.optJSONObject("schedule")?:scheduleData.takeIf{it.length()>0}
            nodes+=nativeDaemonStatusNodes(controls,health,menu.optBoolean("healthEnabled"),schedStatus){if(healthTransport==null)startHealth() else refreshHealth();if(menu.optBoolean("idleMain")){refreshSchedule();session.emit()}}
        }else{
            nodes+=controls.input("license:search","搜尋開源許可",search){search=it.take(200);session.emit()}
            for((i,item) in (licenses?.optJSONArray("entries")?:JSONArray()).modelObjects().withIndex()){
                if(search.isNotBlank()&&!item.toString().contains(search,ignoreCase=true))continue
                nodes+=controls.node("license:$i","license",item.getString("name")).put("url",item.getString("url")).put("detail",listOf(item.optString("author"),item.optString("version"),item.optString("license"),item.optString("description"),item.optString("id")).filter{it.isNotBlank()}.joinToString(" · "))
            }
        }
        model.put("screen",controls.screen("menu:$legal",when(legal){"about"->"關於";"daemons"->"Daemon 狀態";"thanks"->"鳴謝";else->"開源許可"},if(legal=="about")listOf(controls.node("about:brand","brand","SpeedBackup").put("literalLabel",true).put("detail",menu.optJSONArray("info")?.modelObjects()?.firstOrNull{it.optString("id")=="script-version"||session.catalog.homeIconKey(it.optString("key"))=="script-version"}?.optString("value").orEmpty()))+actionRows(nodes,"about") else nodes,listOf(controls.button("legal:return","返回"){back()}),session.status))
    }
    override fun action(value:String){
        if(value=="schedule:back"){
            scheduleOpen=false;scheduleError="";scheduleStatus="";remember();session.emit();return
        }
        if(value.startsWith("schedule:pick:")){
            if(scheduleChoiceId.isNotEmpty()){
                try{
                    val candidateId=scheduleEditId.ifEmpty{java.util.UUID.randomUUID().toString()}
                    session.api.post("schedule-pick",candidateId)
                    scheduleEditId=candidateId
                    scheduleForm=JSONObject(value.substringAfter("schedule:pick:")).put("editId",scheduleEditId)
                    scheduleError="";scheduleStatus="";remember()
                    NativeSession.schedulePickerForm=scheduleForm.toString()
                    choose(scheduleChoiceId)
                }catch(e:Exception){NativeSession.schedulePickerForm=null;scheduleError=e.message.orEmpty();session.emit()}
            }
            return
        }
        if(value.startsWith("schedule:import:")){
            if(scheduleSaving)return
            try{
                val candidateId=scheduleEditId.ifEmpty{java.util.UUID.randomUUID().toString()}
                val res=JSONObject(session.api.post("schedule-import",candidateId))
                scheduleEditId=candidateId
                scheduleForm=JSONObject(value.substringAfter("schedule:import:")).put("editId",scheduleEditId)
                scheduleData=res;scheduleRev++;scheduleError="";scheduleStatus=""
            }catch(e:Exception){
                scheduleError=e.message?.takeIf{it.isNotBlank()}?:"匯入備份清單失敗"
            }
            remember()
            session.emit()
            return
        }
        if(value.startsWith("schedule:save:")){
            if(scheduleSaving)return
            val body=JSONObject(value.substringAfter("schedule:save:")).put("editId",scheduleEditId).toString()
            scheduleSaving=true;scheduleError="";scheduleStatus="";session.emit()
            try{
                val res=JSONObject(session.api.post("schedule",body))
                scheduleData=res;scheduleForm=null;scheduleEditId="";scheduleRev++
                menu.put("schedule",res)
                scheduleStatus=if(res.optBoolean("enabled"))"已儲存排程並啟動監聽" else "已停用排程並退出監聽"
            }catch(e:Exception){
                scheduleError=e.message?.takeIf{it.isNotBlank()}?:"儲存排程失敗"
            }finally{
                scheduleSaving=false
                remember()
                session.emit()
            }
            return
        }
        if(value.startsWith("address-change:dismiss:")){
            val id=value.substringAfter("address-change:dismiss:")
            if(addressChangeNotice?.optString("id")==id){addressChangeNotice=null;session.emit()}
            return
        }
        if(value.startsWith("picker:")){destinationPicker?.action(JSONObject(value.substringAfter(':')));return}
        if(value.startsWith("license:")){
            val id=value.substringAfter(':')
            for((i,item) in (licenses?.optJSONArray("entries")?:JSONArray()).modelObjects().withIndex())if(controls.id("license:$i")==id){session.openLink(item.getString("url"));return}
            return
        }
        if(value.startsWith("menu:")){
            val event=JSONObject(value.substringAfter(':'))
            if(event.optString("kind")=="page"&&event.optLong("revision")>=revision){
                val prevPanel=panel
                panel=event.getInt("index").coerceIn(0,2);revision=event.optLong("revision")
                if(prevPanel!=panel)addressChangeNotice=null
                connectionPrompt.start();if(panel==1)loadBackupStats();session.emit()
            }
        }else when(value){"nav-home"->{if(panel!=0)addressChangeNotice=null;panel=0;session.emit()};"nav-actions"->{if(panel!=1)addressChangeNotice=null;panel=1;connectionPrompt.start()
            if(!localMode() && health.optBoolean("autoDiscovery") && healthTransport!=null && health.optString("status")!="checking")refreshHealth(checkStats=true)
            else loadBackupStats();session.emit()};"nav-style"->{if(panel!=2)addressChangeNotice=null;panel=2;session.emit()};"cancel"->{if(menu.getJSONArray("info").length()>0)session.confirm("確定要離開 SpeedBackup？"){cancel()}else cancel()};"close"->cancel();"back"->back()}
    }
    private fun localRestoreParent() = menu.optBoolean("healthLocal") && choices.any(::nativeMenuBackChoice)

    private fun backPanel():Int? {
        val hasHome=menu.getJSONArray("info").length()>0&&!menu.optBoolean("input")&&!menu.optBoolean("multi")&&!menu.optBoolean("confirm")
        return if(!hasHome||wallpaper||theme||scheduleOpen||legal.isNotEmpty())null else when {
            panel==2->1
            panel==1&&group.isEmpty()&&!localRestoreParent()->0
            else->null
        }
    }
    override fun back(){
        cancelBackupTap()
        destinationPicker?.let{it.back();return}
        if(menu.optBoolean("powerCountdown")||menu.optBoolean("prompt"))return
        if(locationChoice!=null){locationChoice=null;session.emit();return}
        if(connectionPrompt.showing){connectionPrompt.back();return}
        if(submissionBlocked){session.exit();return}
        val hasHome=menu.getJSONArray("info").length()>0&&!menu.optBoolean("input")&&!menu.optBoolean("multi")&&!menu.optBoolean("confirm")
        when{
            scheduleOpen->{scheduleOpen=false;scheduleError="";scheduleStatus="";remember();session.emit()}
            wallpaper->{wallpaper=false;panel=2;session.emit()}
            theme->{theme=false;panel=2;session.emit()}
            legal in setOf("licenses","thanks","daemons")->{legal="about";session.emit()}
            legal.isNotEmpty()->{legal="";panel=2;session.emit()}
            backPanel()!=null->{panel=backPanel()!!;session.emit()}
            (!hasHome||panel==1)&&group.isNotEmpty()->{group="";session.emit()}
            localRestoreParent()->choose("0")
            footerReturn()->choose("0")
            hasHome&&panel>0->{panel=0;session.emit()}
            hasHome->return
            else->cancel()
        }
    }
    override fun tick(){
        if(session.finished||!visible)return
        if(menu.optBoolean("powerCountdown")){remaining=JSONObject(session.api.post("countdown","")).getLong("remainingMs");session.emit()}
        else if(android.os.SystemClock.elapsedRealtime()-pingAt>=30000){pingAt=android.os.SystemClock.elapsedRealtime();session.api.post("ping","")}
    }
    // A countdown is time-driven; ordinary menus only need the server lease heartbeat.
    override val tickIntervalMillis:Long get()=if(menu.optBoolean("powerCountdown"))1000 else 30000
    private fun remember(){if(!session.finished)session.writeState(obj("panel" to panel,"theme" to theme,"wallpaper" to wallpaper,"schedule" to scheduleOpen,"legal" to legal,"group" to group,"text" to text,"picked" to arr(picked)))}
    override fun lifecycle(visible:Boolean){
        val wasVisible=this.visible
        this.visible=visible
        if(visible){
            startHealth();connectionPrompt.start()
            if(!wasVisible&&menu.optBoolean("powerCountdown")&&!session.finished&&!submissionBlocked)
                remaining=JSONObject(session.api.post("countdown","")).getLong("remainingMs")
        }else{if(wasVisible)addressChangeNotice=null;connectionPrompt.pause();stopHealth()}
        remember()
        // Backgrounding only suspends UI refresh; the root deadline continues.
    }
}
