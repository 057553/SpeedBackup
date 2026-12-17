package io.github.yawasau.speedbackup.webview

import org.json.JSONArray
import org.json.JSONObject
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

internal class NativeConsolePage(private val session:NativeSession):NativePage{
    private companion object {
        private val eventLine=Regex("^WEBUI_EVENT(?:\\s|$)")
        private val overallLine=Regex("^-?\\s*完成\\s*(\\d{1,3})%")
        private val ansiEscape=Regex("\u001b\\[[0-?]*[ -/]*[@-~]")
        private val terminalProgress=Regex("(?:%|[0-9]+/[0-9]+)\\s*\\[[\\s█▓▒░■□▏▎▍▌▋▊▉\\\\/━─=><.\\-]*\\]")
        private val percentage=Regex("(?:^|[^0-9])([0-9]{1,3}(?:\\.[0-9]+)?)\\s*%")
        private val countFraction=Regex("(?:^|[^0-9/])([0-9]{1,5})\\s*/\\s*([1-9][0-9]{0,4})(?:$|[^0-9/])")
        private val speedPattern=Regex("([0-9]+(?:\\.[0-9]+)?)\\s*(KB|MB|GB)/s",RegexOption.IGNORE_CASE)
        private val fallbackAppLine=Regex("^(?:備份|备份|恢復|恢复)\\s+(.+)$")
    }
    private val c get()=session.controls
    private val polling=Executors.newSingleThreadScheduledExecutor{r->Thread(r,"native-console-poll").apply{isDaemon=true}}
    private val displayTimer=Executors.newSingleThreadScheduledExecutor{r->Thread(r,"display-hint-expiry").apply{isDaemon=true}}
    private val closed=AtomicBoolean()
    override val tickIntervalMillis:Long=1000L
    private var visible=false
    private var powerApi:NativeApi?=null
    private var powerUrl=""
    private var powerDismissed=""
    private var powerRemaining=30000L
    private fun clearPower(){powerApi?.close();powerApi=null;powerUrl=""}
    private fun finishPower(send:Boolean){
        val api=powerApi?:return
        powerDismissed=powerUrl
        try { api.post(if(send)"choose" else "cancel",if(send)"1" else "") }
        catch(_:Exception){if(send)session.status="關機請求結果尚未確認，請查看日誌。"}
        finally {clearPower();session.emit()}
    }
    private fun syncPower(url:String){
        if(url==powerUrl)return
        clearPower()
        if(url.isEmpty())return
        if(url==powerDismissed)return
        powerApi=NativeApi(url);powerUrl=url
        tick()
    }
    override fun tick(){
        val api=powerApi
        if(api!=null && visible){
            try {powerRemaining=JSONObject(api.post("countdown","")).getLong("remainingMs");session.emit()}
            catch(_:Exception){powerDismissed=powerUrl;clearPower();session.emit()}
        }
        if(!ended && pending.isEmpty() && hasBackendTelemetry && backendEtaAnchor!=null){
            val cur=liveBackendEtaSec()
            if(cur!=lastEmittedEtaSec){
                lastEmittedEtaSec=cur
                pushOverlaySnapshot()
                if(visible) session.emit()
            }
        }
    }
    override fun lifecycle(visible:Boolean){
        this.visible=visible
        if (visible) TaskOverlayState.setForeground(session.appContext, true) else pushOverlaySnapshot()
    }
    private var overlayKind="app"
    private var overlayPkg=""
    private var overlayAppName=""
    private var overlayCount=""
    private var overlaySpeed=""
    private var overlaySize=""
    private var structuredOverlay=false
    private var iconRevision:Long?=null
    private var iconUser=-1
    private var overlayIconB64=""
    private var workers:JSONArray?=null
    private var workerSignature=""
    private var hasBackendTelemetry=false
    private var backendPct:Int?=null
    private var backendEtaSec:Long?=null
    @Volatile private var backendEtaAnchor:Pair<Long,Long>?=null
    private var lastEmittedEtaSec:Long?=null
    private fun liveBackendEtaSec():Long?{
        val (base,baseMs)=backendEtaAnchor ?: return null
        val elapsed=((android.os.SystemClock.elapsedRealtime()-baseMs)/1000L).coerceAtLeast(0L)
        return (base-elapsed).coerceAtLeast(1L)
    }
    private fun resetOverlayTelemetry(){
        workers=null;workerSignature="";iconUser=-1
        overlayKind="app";overlayPkg="";overlayAppName="";overlayCount="";overlaySpeed="";overlaySize="";overlayIconB64=""
        overall=null;hasBackendTelemetry=false;backendPct=null;backendEtaSec=null;backendEtaAnchor=null;lastEmittedEtaSec=null
    }
    private fun applyBackendTelemetry(t:JSONObject){
        hasBackendTelemetry=true
        iconUser=t.optInt("iconUser",-1)
        if(structuredOverlay){
            iconRevision=t.getLong("iconRevision")
            if(t.has("icon"))overlayIconB64=t.getString("icon")
            overlayPkg=t.optString("pkg")
            overlayCount=t.optString("count")
        }
        val nextWorkers=t.optJSONArray("workers")?.takeIf{it.length() in 1..3}
        val signature=nextWorkers?.toString().orEmpty()
        if(signature!=workerSignature){
            workers=nextWorkers
            workerSignature=signature
        }
        if(!t.optBoolean("active",false)){
            if(structuredOverlay){
                overlayKind="app"
                overlayPkg=""
                overlayAppName=""
                overlayIconB64=""
                overall=null
            }
            overlayCount="";overlaySpeed="";overlaySize="";backendPct=null;backendEtaSec=null;backendEtaAnchor=null;lastEmittedEtaSec=null
            return
        }
        val k=t.optString("kind")
        if(k.isNotEmpty()) overlayKind=k
        val p=t.optString("pkg")
        if(p.isNotEmpty() || k in setOf("tail","wifi","comms")) overlayPkg=p
        val a=t.optString("app")
        if(a.isNotEmpty()) overlayAppName=a
        val cnt=t.optString("count")
        if(cnt.isNotEmpty() || k in setOf("wifi","comms")) overlayCount=cnt
        // Backend speed/size are authoritative and intentionally empty between tar phases.
        overlaySpeed=t.optString("speed")
        overlaySize=t.optString("size")
        // Icon is only embedded on initial/reconnect polls; preserve live OVERLAY_ICON otherwise.
        val ic=t.optString("icon")
        if(ic.isNotEmpty()) overlayIconB64=ic
        backendPct=if(t.has("pct")&&!t.isNull("pct")) t.optInt("pct").coerceIn(0,99) else null
        val nextEta=if(t.has("etaSec")&&!t.isNull("etaSec")) t.optLong("etaSec").coerceAtLeast(1L) else null
        backendEtaSec=nextEta
        backendEtaAnchor=nextEta?.let{ it to android.os.SystemClock.elapsedRealtime() }
        lastEmittedEtaSec=nextEta
        if(backendPct!=null) overall=backendPct
    }
    private fun formatSeconds(sec:Long):String {
        val s=sec.coerceAtLeast(1L)
        val m=s/60
        val r=s%60
        return if(m>=60)String.format(java.util.Locale.ROOT,"%d:%02d:%02d",m/60,m%60,r)
        else String.format(java.util.Locale.ROOT,"%02d:%02d",m,r)
    }
    private fun archiveEta():String = liveBackendEtaSec()?.let(::formatSeconds) ?: "估算中"
    private fun cleanOverlayStep(raw:String):String {
        val stripped=raw
            .replace(Regex("(?:已處理約|已处理约)\\s*[0-9]+(?:\\.[0-9]+)?\\s*(?:KB|MB|GB|B)",RegexOption.IGNORE_CASE),"")
            .replace(speedPattern,"")
            .replace(Regex("\\s{2,}")," ")
            .trim()
        return stripped.ifEmpty{"正在處理…"}
    }
    private fun validationPercent():Int? {
        if(overlayKind!="archive_check" && overlayKind!="json_check")return null
        val done=overlayCount.substringBefore('/').toLongOrNull()?:return null
        val total=overlayCount.substringAfter('/',"").toIntOrNull()?:return null
        if(total<=0 || done !in 0L..total.toLong())return null
        return (done*100/total).toInt()
    }
    private fun validationStep(pct:Int)=NativeLanguage.text(session.appContext,"已校驗")+" "+overlayCount+" · "+pct+"%"


    private fun pushOverlaySnapshot(){
        if(shortTool!=null||returning)return
        val state=OverlayJobState.resolve(operationOutcome,stop,ended,exitCode,pending.isNotEmpty())
        val running=state==OverlayJobState.RUNNING
        val success=state==OverlayJobState.SUCCESS
        val error=state==OverlayJobState.FAILED || state==OverlayJobState.PARTIAL
        val isTerminal=state==OverlayJobState.SUCCESS || state==OverlayJobState.PARTIAL ||
            state==OverlayJobState.CANCELLED || state==OverlayJobState.FAILED || state==OverlayJobState.ENDED
        val stagePct=validationPercent()
        val resolvedPct=stagePct ?: backendPct ?: overall
        val pct=if(success)100 else (resolvedPct ?: 0).coerceIn(0,if(stagePct!=null)100 else 99)
        val mode=state.label.ifEmpty { jobTitle.ifBlank { "任務執行中" } }
        val app=if(success)"全部完成" else overlayAppName.ifEmpty {jobTitle.ifBlank {mode}}
        val liveCount=state.progressCount(overlayCount)
        val step=when(state){
            OverlayJobState.RUNNING->stagePct?.let{validationStep(it)}?:cleanOverlayStep(progress)
            OverlayJobState.FINALISING->"已回報成功，正在收尾"
            OverlayJobState.STOPPING->"正在停止工作並清理暫存"
            OverlayJobState.WAITING->"點擊返回查看待處理操作"
            OverlayJobState.FAILED,OverlayJobState.PARTIAL->if(!ended && pending.isEmpty())"正在收尾，點擊查看日誌" else "點擊查看原因與執行日誌"
            else->"點擊查看執行日誌"
        }
        val speed=if(running)overlaySpeed.ifEmpty{"—"} else state.label
        TaskOverlayState.update(session.appContext,TaskOverlaySnapshot(
            active=true,
            itemKind=when{error->"error";success->"done";else->overlayKind},
            packageName=overlayPkg,
            iconBase64=overlayIconB64,iconUser=iconUser,
            modeLabel=mode,
            appName=app,
            countText=liveCount,
            stepText=if(liveCount.isNotEmpty()&&!step.contains(liveCount))"$step · $liveCount" else step,
            percent=pct,
            speedText=speed,
            doneSizeText=overlaySize.ifEmpty{"—"},
            etaText=when { success->"00:00"; !ended && pending.isEmpty()->archiveEta(); else->"—" },
            isDone=success,
            isError=error,
            isTerminal=isTerminal
        ),visible)
    }
    private var cursor=0L
    private var stateRevision:Long?=null
    private var displayDark=false
    private var displaySleep=0
    private var displaySleepDeadline=0L
    private var pending=""
    private var continuedReceipt=""
    private var stop=""
    private var rebootReceipt=""
    private var ended=false
    private var backupRestoreActive=false
    private var operationOutcome=""
    private var resultNotes=""
    private var failureDetail=""
    private var failureCode=0
    private var exitCode:Int?=null
    private var title="工作執行中"
    private var jobTitle=""
    private var progress="正在執行，請查看下方日誌"
    private var streamProgress=""
    private var overall:Int?=null
    private val live=ArrayDeque<JSONObject>()
    private var liveCharacters=0
    private var history:JSONObject?=null
    private val historic=ArrayDeque<JSONObject>()
    private var historyRevision=0L
    private var archiveEnd=0L
    private var direction=""
    private val anomalyMap=java.util.TreeMap<Long,JSONObject>()
    @Volatile private var anomalyScanStarted=false
    @Volatile private var anomalyScanning=false
    private var anomalyIncomplete=false
    private val anomalyScanner=java.util.concurrent.Executors.newSingleThreadExecutor{r->Thread(r,"console-anomaly-scan").apply{isDaemon=true}}
    private fun recordAnomaly(from:Long,text:String,level:Int){
        if(level<=0)return
        if(anomalyMap.size>=500 && !anomalyMap.containsKey(from)){
            anomalyIncomplete=true
            return
        }
        anomalyMap[from]=obj("from" to from,"text" to text.trim(),"level" to level)
    }
    private fun startOlderAnomalyScan(initialFrom:Long){
        if(initialFrom<=0L || anomalyScanStarted || closed.get())return
        anomalyScanStarted=true
        anomalyScanning=true
        anomalyScanner.execute{
            val batch=ArrayList<Triple<Long,String,Int>>()
            fun flush(){
                if(batch.isEmpty() || closed.get())return
                val snapshot=batch.toList()
                batch.clear()
                session.execute{
                    if(closed.get())return@execute
                    var changed=false
                    for((off,txt,lvl) in snapshot){
                        if(anomalyMap.containsKey(off))continue
                        if(anomalyMap.size<500){
                            anomalyMap[off]=obj("from" to off,"text" to txt,"level" to lvl)
                            changed=true
                        }else if(!anomalyIncomplete){
                            anomalyIncomplete=true
                            changed=true
                        }
                    }
                    if(changed)session.emit()
                }
            }
            var incompleteHistory=false
            try{
                var pos=initialFrom
                var pages=0
                while(pos>0L && pages<256 && !closed.get()){
                    val page=JSONObject(session.api.post("history","before\t$pos"))
                    val pageFrom=page.getLong("from")
                    if(pageFrom>=pos){incompleteHistory=true;break}
                    var lineFrom=pageFrom
                    lateinit var scanDec:NativeLogDecoder
                    scanDec=NativeLogDecoder({text,_->
                        if(!eventLine.containsMatchIn(text.trimStart())){
                            val lvl=classifyLogAnomaly(text)
                            if(lvl>0)batch.add(Triple(lineFrom,text.trim(),lvl))
                        }
                        lineFrom=scanDec.position
                    },{},pageFrom,page.optBoolean("iconTail"))
                    scanDec.bytes(android.util.Base64.decode(page.getString("data"),android.util.Base64.DEFAULT),true)
                    pos=pageFrom
                    pages++
                    if(pages%16==0)flush()
                }
                if(pos>0L && pages>=256)incompleteHistory=true
                flush()
            }catch(_:Exception){
                incompleteHistory=true
                flush()
            }finally{
                if(!closed.get())session.execute{
                    if(!closed.get()){
                        anomalyIncomplete=anomalyIncomplete || incompleteHistory
                        anomalyScanning=false
                        session.emit()
                    }
                }
            }
        }
    }
    private fun jumpToAnomaly(offset:Long){
        if(offset<0L)return
        val start=(offset-512L).coerceAtLeast(0L)
        val page=JSONObject(session.api.post("history","after\t$start"))
        archiveEnd=maxOf(archiveEnd,page.getLong("total"))
        historic.clear()
        logDecoder(historic,page.getLong("from"),skipIconTail=page.optBoolean("iconTail"))
            .bytes(android.util.Base64.decode(page.getString("data"),android.util.Base64.DEFAULT),ended)
        direction="resume"
        updateHistory(page.getLong("from"),page.getLong("next"))
        session.emit()
    }
    private var decoder=logDecoder(live,0,true)
    private fun logDecoder(target:ArrayDeque<JSONObject>,start:Long,updateProgress:Boolean=false,skipIconTail:Boolean=false):NativeLogDecoder {
        var from=start
        lateinit var result:NativeLogDecoder
        result=NativeLogDecoder({text,runs->
            if(updateProgress && !structuredOverlay && text.startsWith("WEBUI_EVENT OVERLAY_ITEM\t")){
                val cols=text.trimEnd('\r','\n').split('\t')
                if(cols.size>=5){
                    val kind=cols[1].ifEmpty{"app"}
                    val pkg=cols[3].takeUnless{it=="-"}.orEmpty()
                    val targetUser=if(cols.size>=6) cols[5].toIntOrNull()?.takeIf{it in 0..99999} ?: -1 else iconUser
                    if(kind!=overlayKind || pkg!=overlayPkg || targetUser!=iconUser) overlayIconB64=""
                    overlayKind=kind
                    overlayPkg=pkg
                    iconUser=targetUser
                    val cnt=cols[2]
                    if(cnt!="-" && cnt.isNotEmpty()){
                        overlayCount=cnt
                        val frac=cnt.split('/')
                        val cur=frac.getOrNull(0)?.toIntOrNull()
                        val tot=frac.getOrNull(1)?.toIntOrNull()
                        if(cur!=null && tot!=null && tot>0 && cur in 0..tot && !hasBackendTelemetry) {
                            overall=((cur*100)/tot).coerceIn(0,100)
                        }
                    } else if(overlayKind in setOf("wifi","comms")) {
                        overlayCount=""
                    }
                    val lbl=cols[4].trim()
                    if(lbl.isNotEmpty()) overlayAppName=lbl
                    if(!hasBackendTelemetry){overlaySpeed="";overlaySize=""}
                }
            }
            if(updateProgress && !structuredOverlay && text.startsWith("WEBUI_EVENT OVERLAY_ICON\t")){
                val cols=text.trimEnd('\r','\n').split('\t')
                if(cols.size>=3 && (overlayPkg.isEmpty() || cols[1]==overlayPkg)){
                    overlayIconB64=cols[2]
                }
            }
            if(updateProgress && text.startsWith("WEBUI_EVENT DISPLAY_DARK ")){
                displayDark=text.trim()=="WEBUI_EVENT DISPLAY_DARK 1"
            }
            if(updateProgress && text.startsWith("WEBUI_EVENT DISPLAY_SLEEP ")){
                val parts=text.trim().split(' ')
                val deadline=parts.getOrNull(2)?.toLongOrNull()?.times(1000)?:0L
                val count=parts.getOrNull(3)?.toIntOrNull()?:-1
                val delay=deadline-System.currentTimeMillis()
                if(count in 0..3 && delay in 1..5000){
                    displaySleep=count;displaySleepDeadline=deadline
                    if(count>0 && !closed.get())displayTimer.schedule({session.execute{
                        if(!closed.get() && displaySleepDeadline==deadline && displaySleep>0){displaySleep=0;session.emit()}
                    }},delay,TimeUnit.MILLISECONDS)
                }
            }
            if(!eventLine.containsMatchIn(text.trimStart())){
                if(updateProgress){
                    val trimmed=text.trim()
                    if(trimmed.startsWith("執行：")||trimmed.startsWith("执行：")){
                        val parsed=trimmed.substringAfter("：").trim()
                        if(parsed.isNotEmpty())jobTitle=parsed
                    }
                    val pct=overallLine.find(trimmed)?.groupValues?.get(1)?.toIntOrNull()?.takeIf{it<=100}
                    if(pct!=null){
                        overall=pct
                    } else if(!trimmed.contains("MB/") && !trimmed.contains("KB/") && !trimmed.contains("GB/") && !trimmed.contains("/data/") && !trimmed.contains("/storage/")) {
                        countFraction.find(trimmed)?.let { m ->
                            val cur=m.groupValues[1].toIntOrNull()
                            val tot=m.groupValues[2].toIntOrNull()
                            if(cur!=null && tot!=null && cur in 0..tot){
                                overall=((cur*100)/tot).coerceIn(0,100)
                                overlayCount="$cur/$tot"
                            }
                        }
                    }
                    if(overlayAppName.isEmpty())fallbackAppLine.find(trimmed)?.groupValues?.get(1)?.trim()?.takeIf{
                        it.isNotEmpty() && !it.startsWith("第") && !it.startsWith("剩下") && !it.contains("完成")
                    }?.let{overlayAppName=it}
                }
                val level=classifyLogAnomaly(text)
                val row=c.ephemeral("log",text).put("from",from).put("next",result.position).put("spans",arr(runs.map{obj("text" to it.text,"color" to it.color,"weight" to it.weight)}))
                if(level>=2)row.put("error",true)
                target.add(row)
                recordAnomaly(from,text,level)
                if(target===live){liveCharacters+=text.length;while(live.size>800||liveCharacters>160000)liveCharacters-=live.removeFirst().getString("label").length}
            }
            from=result.position
        },{value->if(updateProgress&&value.isNotBlank()&&!terminalProgress.containsMatchIn(value))progress=value},start,skipIconTail)
        return result
    }
    private fun trimWindow(rows:ArrayDeque<JSONObject>,removeEnd:Boolean){
        var chars=rows.sumOf{it.getString("label").length}
        while(rows.size>800||chars>160000){val row=if(removeEnd)rows.removeLast()else rows.removeFirst();chars-=row.getString("label").length}
    }
    private fun updateHistory(from:Long?=null,next:Long?=null){
        if(historic.isNotEmpty()||from!=null||next!=null)history=obj(
            "from" to (from?:historic.firstOrNull()?.getLong("from")?:history?.optLong("from")?:0L),
            "next" to (next?:historic.lastOrNull()?.getLong("next")?:history?.optLong("next")?:0L))
        historyRevision++
        history?.let{session.writeState(obj("historyFrom" to it.getLong("from")));session.api.post("history-view",it.getLong("from").toString())}
    }
    override fun load(){
        try{
            val page=JSONObject(session.api.post("history","tail"))
            archiveEnd=page.getLong("total")
            val from=page.getLong("from");decoder=logDecoder(live,from,true,page.optBoolean("iconTail"))
            decoder.bytes(android.util.Base64.decode(page.getString("data"),android.util.Base64.DEFAULT));cursor=page.getLong("next")
            if(from>0L)startOlderAnomalyScan(from)
            val saved=session.api.get("history-view").trim().toLongOrNull()
            if(saved!=null){val old=JSONObject(session.api.post("history","after\t$saved"));history=old;historic.clear();logDecoder(historic,old.getLong("from"),skipIconTail=old.optBoolean("iconTail")).bytes(android.util.Base64.decode(old.getString("data"),android.util.Base64.DEFAULT));direction="resume";updateHistory()}
        }catch(e:Exception){
            // A history fallback is ready only after real live data was read and decoded.
            val result=JSONObject(session.api.post("output","0"))
            val from=result.getLong("from");val next=result.getLong("next")
            val bytes=android.util.Base64.decode(result.getString("data"),android.util.Base64.DEFAULT)
            history=null;historic.clear();live.clear();liveCharacters=0;resetOverlayTelemetry()
            decoder=logDecoder(live,from,true,result.optBoolean("iconTail"));decoder.bytes(bytes);cursor=next
            result.optJSONObject("telemetry")?.let(::applyBackendTelemetry)
            session.status="無法接回較早日誌，已改為即時日誌：${e.message}"
        }
        poll()
    }
    private fun schedulePoll(delay:Long){
        if(closed.get()||ended)return
        try{polling.schedule({session.execute{poll()}},delay,TimeUnit.MILLISECONDS)}catch(_:java.util.concurrent.RejectedExecutionException){}
    }
    private fun poll(){
        if(closed.get())return
        // Long polling owns a separate worker; stop/continue never queue behind it.
        val request=cursor.toString()+(stateRevision?.let{"\t$it"+(iconRevision?.let{rev->"\t$rev"}?:"")}?:"")
        polling.execute{
            try{
                val result=JSONObject(session.api.post("output",request))
                session.execute{
                    if(!closed.get()){
                      var retryDelay:Long?=null
                      try{
                        val priorWorkers=workerSignature
                        val before=listOf(cursor,pending,stop,ended,backupRestoreActive,operationOutcome,resultNotes,failureDetail,failureCode,title,progress,session.status,powerUrl,rebootReceipt,backendPct,backendEtaSec,overlayKind,overlayPkg,overlayAppName,overlayCount,overlaySpeed,overlaySize,overlayIconB64)
                        val initial=firstOutput
                        firstOutput=false
                        // A successful continue clears the server receipt before the
                        // replacement page arrives. Keep the previous card until then.
                        if(!returning)shortTool=result.optJSONObject("tool")
                        syncPower(result.optString("modal"))
                        val bytes=android.util.Base64.decode(result.getString("data"),android.util.Base64.DEFAULT)
                        if(result.getLong("from")!=cursor){live.clear();liveCharacters=0;resetOverlayTelemetry();decoder=logDecoder(live,result.getLong("from"),true,result.optBoolean("iconTail"))}
                        structuredOverlay=result.optJSONObject("telemetry")?.has("iconRevision")==true
                        decoder.bytes(bytes);cursor=result.getLong("next");stateRevision=if(result.has("revision")&&!result.isNull("revision"))result.getLong("revision") else null
                        if(session.status.startsWith("日誌連線失敗：")||session.status.startsWith("日誌資料處理失敗："))session.status=""
                        backupRestoreActive=result.optBoolean("backupRestoreActive")
                        operationOutcome=result.optString("operationOutcome")
                        resultNotes=result.optString("resultNotes")
                        failureDetail=result.optString("failureDetail")
                        failureCode=result.optInt("failureCode")
                        pending=result.optString("pending")
                        // A poll already in flight can still carry the accepted receipt.
                        if(pending.isNotEmpty() && pending!=continuedReceipt)continuedReceipt=""
                        stop=result.optString("stopStatus");rebootReceipt=result.optString("rebootReceipt")
                        if(stop=="failed")session.status="停止未完成；請查看日誌中的原因，可再次點擊停止工作。"
                        else if(stop in setOf("graceful","forced")&&session.status.startsWith("已要求停止"))session.status=""
                        if(result.has("progress")){
                            val nextProgress=result.getString("progress").replace(ansiEscape,"").filter{it>=' '}
                            if(nextProgress.isNotEmpty()||streamProgress.isNotEmpty())progress=nextProgress.ifBlank{"正在執行，請查看下方日誌"}
                            streamProgress=nextProgress
                        }
                        result.optJSONObject("telemetry")?.let(::applyBackendTelemetry)
                        if(!result.isNull("rc")&&bytes.isEmpty()&&stop!="stopping"){
                            ended=true;continuedReceipt="";decoder.bytes(ByteArray(0),true)
                            val rc=result.getInt("rc");exitCode=rc
                            if(rc==0&&operationOutcome=="clean-exit"){
                                runCatching{session.api.post("close","")}
                                session.exit()
                                return@execute
                            }
                            title=when(stop){"graceful"->"工作已停止";"forced"->"工作已強制終止";else->if(rc==0)"工作已結束" else "工作未完成（返回碼 $rc）"}
                            progress=if(rc==0)"工作已結束，詳細結果請查看下方日誌。" else "請查看下方日誌中的錯誤與處理結果。"
                        }else title=if(pending.isNotEmpty())"等待操作" else if(stop=="stopping")"正在停止工作" else "工作執行中"
                        if(initial||bytes.isNotEmpty()||before!=listOf(cursor,pending,stop,ended,backupRestoreActive,operationOutcome,resultNotes,failureDetail,failureCode,title,progress,session.status,powerUrl,rebootReceipt,backendPct,backendEtaSec,overlayKind,overlayPkg,overlayAppName,overlayCount,overlaySpeed,overlaySize,overlayIconB64)){
                            pushOverlaySnapshot()
                            session.emit()
                        }else if(visible && priorWorkers!=workerSignature){
                            session.emit()
                        }
                      }catch(e:Exception){retryDelay=2000;session.status="日誌資料處理失敗：${e.javaClass.simpleName}";session.diagnostic("native-output-decode");runCatching{session.emit()}}
                      // Immediately re-arm the server event wait. No client sampling delay.
                      finally{
                        if(!ended){
                            // Legacy/no-revision and exit-during-stop responses cannot long-wait.
                            val delay=retryDelay?:if(stateRevision==null||(!result.isNull("rc")&&stop=="stopping"))250L else null
                            if(delay!=null)schedulePoll(delay)else poll()
                        }
                      }
                    }
                }
            }catch(e:Exception){if(!closed.get())session.execute{session.status="日誌連線失敗：${e.message}";session.emit();schedulePoll(2000)}}
        }
    }
    private fun loadHistory(which:String){
        if(history==null){historic.clear();historic.addAll(live);if(historic.isEmpty())return;history=obj("from" to historic.first().getLong("from"),"next" to historic.last().getLong("next"))}
        val from=history!!.getLong("from");val next=history!!.getLong("next")
        if(which=="after"&&next>=maxOf(cursor,archiveEnd))return
        val page=JSONObject(session.api.post("history",if(which=="before")"before\t$from" else "after\t$next"))
        archiveEnd=maxOf(archiveEnd,page.getLong("total"))
        val rows=ArrayDeque<JSONObject>()
        logDecoder(rows,page.getLong("from"),skipIconTail=page.optBoolean("iconTail")).bytes(android.util.Base64.decode(page.getString("data"),android.util.Base64.DEFAULT),which=="before"||ended)
        if(which=="before"){for(row in rows.toList().asReversed())historic.addFirst(row);trimWindow(historic,true)}
        else{historic.addAll(rows);trimWindow(historic,false)}
        direction=which
        // Hidden diagnostic/blank rows still consume archive bytes. Advance even
        // when a whole page has no visible rows, avoiding repeated prefetches.
        updateHistory(if(which=="before")page.getLong("from")else historic.firstOrNull()?.getLong("from")?:from,
            if(which=="after")page.getLong("next")else historic.lastOrNull()?.getLong("next")?:next)
    }
    private fun latest(){
        session.api.post("history-view","live")
        session.writeState(JSONObject())
        history=null;historic.clear();direction="live"
        historyRevision++;session.emit()
    }
    @Volatile private var firstOutput=true
    @Volatile private var shortTool:JSONObject?=null
    private var resultPage=0
    private var returning=false
    private var showReturning=false
    private fun returnFromTool(){
        if(ended){session.openMainMenu();return}
        val receipt=pending
        if(receipt.isEmpty()||returning)return
        session.api.post("continue",receipt)
        returning=true
        pending=""
        session.emit()
        session.later(350){if(returning){showReturning=true;session.emit()}}
    }
    private fun renderTool(model:JSONObject,tool:JSONObject?){
        val action=tool?.optString("action").orEmpty()
        val name=when(action){
            "Stats_Dispatch"->"目前備份統計"
            "Check_json"->"JSON 結構檢查"
            "wifi"->"備份 Wi-Fi"
            "recover_wifi"->"恢復 Wi-Fi"
            "convert"->"轉換資料夾名稱"
            "remote_network_diagnostics"->"進階網路診斷"
            else->"處理中"
        }
        val nodes=mutableListOf<JSONObject>()
        val footer=mutableListOf<JSONObject>()
        val done=ended||(!showReturning&&(pending.isNotEmpty()||returning))
        val data=tool?.optJSONObject("data")
        val items=data?.optJSONArray("items")?:JSONArray()
        val diagnostic=action=="remote_network_diagnostics"
        val summary=mutableListOf<String>()
        val language=session.appearance.values["language"]?:"zh-Hans"
        fun tr(s:String)=session.catalog.text(s,language)
        fun endpoint(row:JSONObject):String{
            val tls=row.optString("status")=="tls_unconfirmed"
            val status=when(row.optString("status")){
                "confirmed","confirmed_auth_required"->"已確認 WebDAV"
                "auth_unconfirmed"->"尚未確認 WebDAV"
                else->"憑證待確認"
            }
            val auth=if(row.optBoolean("authRequired"))"需要登入" else "未驗證身分"
            val connection=if(tls)"TLS 憑證不受信任" else if(row.optBoolean("connected"))"已連線 · HTTP ${row.optString("http")}" else "連線未確認"
            return row.optString("target")+"\n"+tr("$status · $connection · $auth · ${row.optString("latencyMs")} ms")
        }
        if(!done){
            val label=if(returning)"正在返回主選單…" else if(tool==null)"正在讀取工作狀態…" else "正在執行$name…"
            nodes+=c.node("tool:loading","loading",label).put("indicator","orbit")
            if(!returning)footer+=c.button("tool:background","收合至背景"){session.background()}
        }else{
            val failed=tool?.optInt("code",-1)!=0 || failureCode!=0 || operationOutcome in setOf("failed","partial","cancelled") || (ended&&exitCode!=0)
            val hasWarn=data==null || operationOutcome=="partial"
                || (action=="Check_json"&&data.optInt("total")==0)
                || (action=="Stats_Dispatch"&&data.optLong("valid")<data.optLong("total"))
                || (action=="Check_json"&&items.length()>0)
                || (action=="convert"&&(data?.optInt("skipped")?:0)>0)
                || (action=="Stats_Dispatch"&&data!=null&&data.optInt("apps")==0&&data.optInt("media")==0)
                || (diagnostic&&items.length()==0)
            val pillState=when{
                operationOutcome=="partial"->"warning"
                failed->"offline"
                hasWarn->"warning"
                else->"ready"
            }
            val heading=when{
                operationOutcome=="partial"->"部分完成"
                failed->"未完成"
                data==null->"未收到完整結果"
                action=="Stats_Dispatch"&&data.optInt("apps")==0&&data.optInt("media")==0->"找不到備份，請確認備份位置與索引"
                action=="Stats_Dispatch"&&data.optLong("valid")<data.optLong("total")->"有無效的備份索引"
                action=="Check_json"&&data.optInt("total")==0->"找不到 app_details.json"
                action=="Check_json"&&items.length()==0->"全部 JSON 結構正常"
                action=="Check_json"->"有欄位需要檢查"
                diagnostic&&items.length()==0->"沒有找到 WebDAV 服務"
                action=="convert"&&data.optInt("skipped")>0->"已完成，有略過的項目"
                else->"已完成"
            }
            data class MetricRow(val label:String,val value:String,val icon:String,val detail:String="")
            val metrics=mutableListOf<MetricRow>()
            var heroNumber=""
            if(data!=null)when(action){
                "Stats_Dispatch"->{
                    val total=data.optLong("total")
                    val valid=data.optLong("valid")
                    val rate=if(total==0L)"無 JSON" else "$valid/$total (${String.format(java.util.Locale.ROOT,"%.1f",valid*100.0/total)}%)"
                    heroNumber=data.optString("size")
                    metrics+=MetricRow("應用程式","${data.optLong("apps")} 個","backup")
                    metrics+=MetricRow("媒體／自訂資料夾","${data.optLong("media")} 個","backup_media")
                    metrics+=MetricRow("檔案總數","${data.optLong("files")} 個","list_location")
                    metrics+=MetricRow("含 SSAID 的應用","${data.optLong("ssaid")} 個","selinux")
                    metrics+=MetricRow("JSON 有效率",rate,"tools")
                    summary+="備份總大小 ${data.optString("size")}"
                    metrics.forEach{summary+="${it.label} ${it.value}"}
                }
                "Check_json"->{
                    val total=data.optInt("total")
                    val normal=data.optInt("normal")
                    val corrupt=data.optInt("corrupt")
                    val warn=(total-normal-corrupt).coerceAtLeast(0)
                    heroNumber="$normal / $total"
                    metrics+=MetricRow("檢查總數","$total 份","list_location")
                    metrics+=MetricRow("結構正常","$normal 份","tools")
                    metrics+=MetricRow("欄位警告","$warn 份","low_battery_mode")
                    metrics+=MetricRow("檔案損壞","$corrupt 份","blacklist")
                    summary+="共 $total 份 · 正常 $normal 份 · 警告 $warn 份 · 損壞 $corrupt 份"
                }
                "convert"->{
                    val converted=data.optInt("converted")
                    val skipped=data.optInt("skipped")
                    val convFailed=data.optInt("failed")
                    heroNumber="$converted"
                    metrics+=MetricRow("已改名資料夾","$converted 個","Backup_suffix")
                    metrics+=MetricRow("已略過","$skipped 個","low_battery_mode")
                    metrics+=MetricRow("失敗","$convFailed 個","blacklist")
                    summary+="已改名 $converted 個 · 略過 $skipped 個 · 失敗 $convFailed 個"
                }
                "wifi","recover_wifi"->{
                    when(data.optString("reason")){
                        "missing"->summary+="找不到 wifi.json，請確認所選備份包含 Wi-Fi 設定。"
                        "publish"->summary+="Wi-Fi 設定尚未完成儲存，請檢查備份位置與連線。"
                        "collect"->summary+="無法讀取或儲存 Wi-Fi 設定，請確認系統權限與可用空間。"
                        else->{
                            val label=if(action=="wifi")"已備份網路" else "已恢復網路"
                            val netVal=if(data.isNull("networks"))"無法確認" else "${data.optInt("networks")} 個"
                            if(!data.isNull("networks"))heroNumber="${data.optInt("networks")}"
                            metrics+=MetricRow(label,netVal,"remote_type")
                            if(action=="recover_wifi"){
                                metrics+=MetricRow("不支援","${data.optInt("unsupported")} 個","low_battery_mode")
                                metrics+=MetricRow("失敗","${data.optInt("failed")} 個","blacklist")
                            }
                            summary+="$label $netVal"
                            if(action=="wifi"&&failed)summary+="未能確認備份已完整儲存，請檢查備份位置與連線。"
                        }
                    }
                }
                "remote_network_diagnostics"->{
                    val target=data.optString("target")
                    val confirmed=data.optInt("confirmed")
                    val candidates=data.optInt("candidates")
                    heroNumber="$confirmed"
                    metrics+=MetricRow("掃描目標",if(target=="auto")"自動搜尋" else target,"discovery")
                    metrics+=MetricRow("已確認 WebDAV","$confirmed 個","remote_type")
                    metrics+=MetricRow("待確認候選","$candidates 個","low_battery_mode")
                    summary+="WebDAV · ${if(target=="auto")"自動搜尋" else target} · 已確認 $confirmed 個 · 待確認 $candidates 個"
                }
            }
            val notes=mutableListOf<String>()
            if(action=="wifi"||action=="recover_wifi"){
                if(data?.optString("reason") in setOf("missing","publish","collect"))notes.addAll(summary)
                else if(action=="wifi"&&failed&&summary.size>1)notes+=summary.last()
            }
            if(failed&&(notes.isEmpty()||failureDetail.isNotBlank()))notes+=failureDetail.ifBlank{"工作未能完整執行，請檢查來源與權限後重試。"}
            if(resultNotes.isNotBlank())notes+=resultNotes
            if(data==null&&!failed)notes+="請先確認備份內容，再決定是否重試。"
            if((data?.optInt("omitted")?:0)>0)notes+="清單過長，另有 ${data?.optInt("omitted")} 項未顯示。"

            val heroLines=mutableListOf<JSONObject>()
            val headNode=c.node("tool:heading","heading",heading)
            if(heroNumber.isNotEmpty())headNode.put("trailingNumber",heroNumber)
            heroLines+=c.node("tool:pill","text",name).put("statusPill",pillState)
            heroLines+=headNode
            notes.forEachIndexed{i,s->heroLines+=c.node("tool:note:$i","text",s).put("muted",true)}
            nodes+=c.group("tool:summary","card",heroLines)

            if(metrics.isNotEmpty()){
                val mRows=metrics.mapIndexed{i,m->
                    c.group("tool:m:$i","setting",listOf(c.node("tool:mv:$i","text",m.value).put("muted",true).put("literalLabel",diagnostic&&i==0&&data?.optString("target")!="auto")),m.label)
                        .put("iconKey",m.icon)
                        .put("detail",m.detail)
                        .put("first",i==0)
                        .put("last",i==metrics.lastIndex)
                }
                nodes+=c.group("tool:metrics","settings-section",mRows)
            }

            val start=resultPage*20
            val end=minOf(start+20,items.length())
            if(end>start){
                nodes+=c.node("tool:items:heading","heading",if(diagnostic)"掃描結果" else "異常清單").put("settingCategory",true)
                val itemRows=(start until end).mapIndexed{idx,i->
                    val row=items.getJSONObject(i)
                    if(diagnostic){
                        val targetUrl=row.optString("target")
                        val sub=endpoint(row).substringAfter('\n',"")
                        val st=row.optString("status")
                        val badge=if(st in setOf("confirmed","confirmed_auth_required"))"ready" else "warning"
                        val icon=if(badge=="ready")"remote_type" else "low_battery_mode"
                        c.group("tool:item:$i","setting",listOf(c.node("tool:ist:$i","text","${row.optString("latencyMs")} ms").put("statusPill",badge).put("literalLabel",true)),targetUrl)
                            .put("iconKey",icon)
                            .put("literalLabel",true).put("detail",sub)
                            .put("first",idx==0)
                            .put("last",i==end-1)
                    }else{
                        val corrupt=row.optString("status")=="CORRUPT"
                        val stLabel=if(corrupt)"損壞或格式錯誤" else "欄位不完整"
                        val pathStr=row.optString("path")
                        c.group("tool:item:$i","setting",listOf(c.node("tool:ist:$i","text",stLabel).put("statusPill",if(corrupt)"offline" else "warning")),pathStr)
                            .put("literalLabel",true).put("iconKey",if(corrupt)"blacklist" else "low_battery_mode")
                            .put("detail","")
                            .put("first",idx==0)
                            .put("last",i==end-1)
                    }
                }
                nodes+=c.group("tool:items","settings-section",itemRows)
            }
            val totalPages=((items.length()+19)/20).coerceAtLeast(1)
            if(items.length()>20)nodes+=c.group("tool:pages","row",listOf(
                c.button("tool:prev","上一頁",start==0){if(resultPage>0)resultPage--;session.emit()},
                c.node("tool:page","text","${resultPage+1} / $totalPages").put("centerLabel",true),
                c.button("tool:next","下一頁",start+20>=items.length()){if((resultPage+1)*20<items.length())resultPage++;session.emit()}
            ))
            if(diagnostic){
                footer+=c.button("tool:copy","複製結果"){
                    val text=(listOf(tr(name),tr(heading))+summary.map(::tr)+(0 until items.length()).map{endpoint(items.getJSONObject(it))}).joinToString("\n")
                    session.status=try{
                        require(text.toByteArray().size<800000)
                        val cm=requireNotNull(session.appContext.getSystemService(android.content.ClipboardManager::class.java))
                        cm.setPrimaryClip(android.content.ClipData.newPlainText(tr(name),text))
                        "已複製診斷結果"
                    }catch(_:Exception){"複製失敗，請縮小搜尋範圍後重試。"}
                    session.emit()
                }
            }
            footer+=c.button("tool:continue",if(returning&&!ended)"正在返回…" else "返回主選單",returning&&!ended){returnFromTool()}.put("primary",true).put("materialPrimary",true)
        }
        val screen=c.screen("tool:$action:$resultPage",name,nodes,footer,session.status)
        attachPrompts(screen)
        // The first poll is a loading state of the console, never a Back destination.
        model.put("screen",screen).put("sectionRoute","console").put("backRoute","").put("returnToMenu",done)
    }
    private fun attachPrompts(screen:JSONObject){
        if(displaySleep>0 && !ended && System.currentTimeMillis()<displaySleepDeadline){
            screen.put("dialog",obj("id" to c.bind("console:display-sleep"){_,_,_->},"nodes" to arr(listOf(
                c.node("console:display-sleep:title","heading","螢幕即將關閉").put("trailingNumber",displaySleep.toString()),
                c.node("console:display-sleep:hint","text","短按音量上喚醒螢幕，短按音量下再次關閉。\n請勿按電源鍵，真正鎖屏可能干擾備份／恢復。")
            ))))
        }
        if(powerApi!=null){
            val actions=c.group("console:power:actions","row",listOf(
                c.button("console:power:cancel","取消"){finishPower(false)},
                c.button("console:power:send","送出"){finishPower(true)}.put("primary",true)
            )).put("dialogAction",true)
            screen.put("dialog",obj("id" to c.id("console:power"),"buttonOnly" to true,"nodes" to arr(listOf(
                c.node("console:power:title","heading","電腦關機倒數").put("trailingNumber",((powerRemaining+999)/1000).toString()),
                c.node("console:power:hint","text","熄屏或切到背景仍會倒數，到期自動送出關機請求；可按取消停止。"),actions
            ))))
        }
    }
    override fun render(model:JSONObject){
        if(firstOutput||shortTool!=null||returning){renderTool(model,shortTool);return}
        fun navigate(which:String,value:String){
            if(value.toLongOrNull()!=historyRevision)return
            try{loadHistory(which)}finally{historyRevision++;session.emit()}
        }
        val readId=c.bind("console:read"){kind,_,_->if(kind=="click"&&history==null&&live.isNotEmpty()){historic.clear();historic.addAll(live);direction="read";updateHistory();session.emit()}}
        val canOlder=(history?.optLong("from")?:live.firstOrNull()?.optLong("from")?:0)>0
        val older=c.bind("console:older"){kind,value,_->if(kind=="click"&&canOlder)navigate("before",value)}
        val newer=c.bind("console:newer"){kind,value,_->if(kind=="click"&&history!=null)navigate("after",value)}
        val canNewer=history?.optLong("next")?.let{it<maxOf(cursor,archiveEnd)}?:false
        val latestId=c.bind("console:latest"){kind,value,_->
            if(kind=="click"&&history!=null&&value.toLongOrNull()==historyRevision){
                // New output may have arrived since the UI observed the bottom.
                if(history!!.getLong("next")<maxOf(cursor,archiveEnd))navigate("after",value)else if(history!!.getLong("next")<=cursor)latest()
            }
        }
        // A deliberate jump follows the live buffer even if paging advanced the revision.
        val followLiveId=c.bind("console:followLive"){kind,_,_->
            if(kind=="click"&&history!=null)latest()
        }
        val jumpAnomalyId=c.bind("console:jumpAnomaly"){kind,value,_->
            if(kind=="click")value.toLongOrNull()?.let{runCatching{jumpToAnomaly(it)}}
        }
        val cleanedProgress=if(terminalProgress.containsMatchIn(progress))"" else progress
        val leavingConsole=!ended&&continuedReceipt.isNotEmpty()
        val pendingComplete=!ended && (pending.isNotEmpty()||leavingConsole)
        val validation=validationPercent()
        val shownProgress=when{
            leavingConsole->"正在返回主選單…"
            ended->"原工作已結束"
            pending.isNotEmpty()->"點擊返回主選單"
            validation!=null->validationStep(validation)
            cleanedProgress.isNotBlank()->cleanedProgress
            jobTitle.isNotBlank()->jobTitle
            else->"正在執行，請查看下方日誌"
        }
        val percent=percentage.find(shownProgress)?.groupValues?.get(1)?.toDoubleOrNull()?.takeIf{it<=100}
        val shownOverall=validation ?: if(hasBackendTelemetry) (backendPct ?: overall) else overall
        val rows=mutableListOf<JSONObject>(
            obj("key" to "overall","label" to (shownOverall?.let{"整體進度 $it%"}?:"整體進度 · 準備中"),"value" to ((shownOverall?:0)/100.0),"visible" to !ended,"indeterminate" to false),
            obj("key" to "phase","label" to shownProgress,"value" to (if(ended)1.0 else (percent?:0.0)/100),"visible" to (!ended&&!pendingComplete),"indeterminate" to (!ended&&percent==null))
        )
        val outcome=when {
            !ended && !pendingComplete -> ""
            ended && stop in setOf("graceful","forced") -> "cancelled"
            ended && exitCode!=0 && operationOutcome!="cancelled" && operationOutcome!="partial" -> "failed"
            else -> operationOutcome
        }
        val outcomeTitle=when(outcome) {
            "success" -> "作業已完成"
            "partial" -> "作業部分完成"
            "failed" -> "作業未完成"
            "cancelled" -> "作業已中止"
            else -> ""
        }
        val outcomeDetail=when(outcome) {
            "success" -> "本輪作業成功完成。"
            "partial","failed" -> {
                val reason=failureDetail.ifBlank { "未收到詳細原因。請查看下方錯誤訊息，必要時分享診斷包。" }
                val code=if(failureCode!=0)failureCode else exitCode?:0
                if(code!=0)"$reason\n退出碼：$code" else reason
            }
            "cancelled" -> "請查看下方日誌中的中止原因。"
            else -> ""
        }
        val displayTitle=if(leavingConsole)"正在返回主選單…" else outcomeTitle.ifEmpty { if(pendingComplete)"等待返回主選單" else title }
        val animate=!ended&&!pendingComplete&&!model.getBoolean("reducedMotion")
        val jobState=OverlayJobState.resolve(operationOutcome,stop,ended,exitCode,pendingComplete)
        val isSuccess=jobState==OverlayJobState.SUCCESS
        val isError=jobState==OverlayJobState.FAILED || jobState==OverlayJobState.PARTIAL
        val stagePct=validationPercent()
        val resolvedPct=stagePct ?: backendPct ?: overall
        val effectivePct=if(isSuccess)100 else (resolvedPct ?: 0).coerceIn(0,if(stagePct!=null)100 else 99)
        val effectiveSize=overlaySize
        val effectiveEta=when { isSuccess->"00:00"; !ended && !pendingComplete->archiveEta(); else->"—" }
        val nodes=mutableListOf(c.node("console:status","progress")
            .put("rows",arr(rows))
            .put("consoleFixed",true)
            .put("workers",if(ended||pendingComplete)null else workers)
            .put("jobTitle",jobTitle)
            .put("ended",ended)
            .put("pendingComplete",pendingComplete)
            .put("finalising",jobState==OverlayJobState.FINALISING)
            .put("outcome",outcome)
            .put("outcomeTitle",outcomeTitle)
            .put("outcomeDetail",listOf(outcomeDetail,resultNotes).filter { it.isNotBlank() }.joinToString("\n"))
            .put("itemKind",when{isError->"error"; isSuccess->"done"; else->overlayKind})
            .put("packageName",overlayPkg)
            .put("appName",overlayAppName)
            .put("countText",jobState.progressCount(overlayCount))
            .put("stepText",cleanOverlayStep(shownProgress))
            .put("speedText",overlaySpeed)
            .put("sizeText",effectiveSize)
            .put("etaText",effectiveEta)
            .put("iconBase64",overlayIconB64).put("iconUser",iconUser)
            .put("overallPct",effectivePct)
            .put("animate",animate)
            .put("motion",animate&&session.appearance.dark()),c.node("console:heading","heading","執行日誌"))
        nodes+=if(history!=null)historic.toList() else live.toList()
        val footer=mutableListOf<JSONObject>()
        if(rebootReceipt.isNotEmpty())footer+=c.button("console:reboot","重啟手機"){
            val receipt=rebootReceipt
            session.confirm("現在重啟手機？請先儲存其他應用中尚未儲存的內容。"){
                try{session.status=session.api.post("reboot",receipt)}
                catch(_:Exception){session.status="重啟請求結果尚未確認，請檢查手機狀態。"}
                finally{rebootReceipt="";session.emit()}
            }
        }
        if(ended){
            footer+=c.button("console:menu","返回主選單"){session.openMainMenu()}.put("primary",true).put("materialPrimary",true)
            footer+=c.button("console:close","關閉"){session.api.post("close","");session.exit()}
        }
        else{
            if(pendingComplete&&stop!="stopping"){
                footer+=c.button("console:continue",if(leavingConsole)"正在返回…" else "返回主選單",leavingConsole){
                    val receipt=pending
                    if(receipt.isNotEmpty()&&continuedReceipt.isEmpty()&&!ended){
                        session.api.post("continue",receipt)
                        continuedReceipt=receipt
                        pending=""
                        session.emit()
                    }
                }.put("primary",true).put("materialPrimary",true)
            }
            footer+=c.button("console:background","收合至背景"){session.background()}
            if(!pendingComplete)footer+=c.button("console:stop","停止工作",stop=="stopping"){session.confirm("停止目前工作？執行中的備份／恢復會中斷。"){session.status=session.api.post("stop","stop-current-job");stop="stopping";session.emit()}}.put("destructive",true)
        }
        val screen=c.screen("console",displayTitle,nodes,footer,session.status.ifEmpty{if(ended)"原工作已結束，不會自動再跑一次" else if(leavingConsole)"正在返回主選單…" else if(pendingComplete)"可捲動查看日誌，或返回主選單" else "離開 SpeedBackup 後，工作仍會繼續執行"},"已連線 · 關閉畫面不會中止作業")
        attachPrompts(screen)
        screen.put("history",obj("active" to (history!=null),"loading" to false,"revision" to historyRevision,"direction" to direction,"canLoadOlder" to canOlder,"olderId" to older,"canLoadNewer" to canNewer,"newerId" to newer,"followLiveId" to followLiveId,"latestId" to (if((history?.optLong("next")?:0)<=cursor)latestId else ""),"readId" to readId))
        screen.put("displayDark",displayDark && !ended && !pendingComplete)
        screen.put("anomalies",arr(anomalyMap.values.toList()))
        screen.put("anomalyScanning",anomalyScanning)
        screen.put("anomalyIncomplete",anomalyIncomplete)
        screen.put("jumpAnomalyId",jumpAnomalyId)
        // Reading older log rows is an in-place scroll mode, not a navigation entry.
        // Keep the same route and LazyListState through live/history handoff.
        model.put("screen",screen).put("sectionRoute","console")
            .put("foregroundBackupRestore",backupRestoreActive&&!ended&&!pendingComplete)
            .put("backRoute","")
    }
    override fun action(value:String){when(value){"back","close"->back()}}
    override fun back(){if(powerApi!=null||returning&&!showReturning&&!ended)return;if(shortTool!=null&&(ended||pending.isNotEmpty())){returnFromTool();return};if(history!=null){latest();return};if(ended){session.api.post("close","");session.exit()}else session.background()}
    override fun close(){TaskOverlayState.clear(session.appContext);clearPower();closed.set(true);polling.shutdownNow();anomalyScanner.shutdownNow();displayTimer.shutdownNow()}
}
