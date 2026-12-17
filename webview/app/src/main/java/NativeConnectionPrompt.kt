package io.github.yawasau.speedbackup.webview

import org.json.JSONObject

/** A discovery offer never starts a backup. Only the explicitly selected host gets credentials. */
internal class NativeConnectionPrompt(private val session:NativeSession,private val eligible:()->Boolean,private val automatic:()->Boolean,private val protocolFilter:()->String?={null}):AutoCloseable {
    private val c get()=session.controls
    private var scan:NativeDiscovery?=null
    private var offered=false
    private var closed=false
    private var requested=false
    private var setupType:String?=null
    private fun activeType():String=NativeDiscovery.normalizeProtocol(setupType?:protocolFilter())
    private var afterSave:(()->Unit)?=null
    fun setup(type:String,onSaved:()->Unit){
        if(closed||saving)return
        connected()
        setupType=type;afterSave=onSaved;showing=true;start();session.emit()
    }
    var showing=false; private set
    private var selected:NativeDiscovery.Endpoint?=null
    private var user=""
    private var password=""
    private var revision=""
    private var revisionEpoch=0L
    private var revisionTransport:NativeApi?=null
    private var revisionLoading=false
    private var checkingSaved=false
    private fun clearRevision(){checkingSaved=false;revisionLoading=false;++revisionEpoch;revisionTransport?.close();revisionTransport=null;revision=""}
    private fun loadRevision(){
        clearRevision()
        val epoch=revisionEpoch
        val api=session.api.fork();revisionTransport=api
        checkingSaved=true;revisionLoading=true;message="正在讀取連線設定…";session.emit()
        Thread({
            val value=try{api.get("connection-revision")}catch(_:Exception){""}
            finally{api.close()}
            session.execute{
                if(!closed&&showing&&revisionEpoch==epoch&&revisionTransport===api){
                    revisionLoading=false;revisionTransport=null;revision=value
                    message=if(value.isEmpty())"無法讀取設定版本，請取消後重試。" else "正在確認已儲存的伺服器…"
                    if(value.isNotEmpty())verify(true)
                    session.emit()
                }
            }
        },"native-connection-revision").apply{isDaemon=true;start()}
    }
    private var message=""
    private var saving=false
    private var foundAny=false
    private var completed=false
    private var scanError=""
    val scanning get()=scan?.running==true
    val found get()=foundAny
    val searched get()=completed
    val error get()=scanError
    private fun canOffer()=setupType!=null || (eligible()&&(requested||automatic()))
    val manualSearch get()=showing&&requested&&setupType==null
    fun reopen(){
        if(closed||saving||showing||!eligible())return
        requested=true
        showing=true
        if(!scanning){
            scan?.close();scan=null
            offered=false
            start()
        }
        offered=true
    }
    private fun rescan(){
        if(closed||saving||scanning||scan?.resolving==true)return
        clearRevision()
        selected=null;user="";password="";message=""
        c.forgetPrefix("connection:user");c.forgetPrefix("connection:password")
        scan?.close();scan=null;offered=false;requested=true
        start();session.emit()
    }
    fun connected(){
        if(saving||setupType!=null)return
        clearRevision();scan?.close();scan=null;showing=false;selected=null;user="";password="";message=""
        foundAny=false;completed=false;scanError="";requested=false;offered=false
        c.forgetPrefix("connection:user");c.forgetPrefix("connection:password")
    }
    fun pause(){if(saving)return;if(showing){back(false)}else{scan?.close();scan=null}}
    fun start(){
        if(closed||offered||!canOffer())return
        if(scan!=null){if(foundAny){offered=true;showing=true};return}
        completed=false;scanError="";foundAny=false
        scan=NativeDiscovery(session,activeType()){
            foundAny=scan?.hasMatched==true
            completed=scan?.running==false&&scan?.failed==false
            scanError=if(scan?.failed==true)scan?.message.orEmpty() else ""
            if(!offered&&canOffer()&&foundAny){offered=true;showing=true}
        }
        scan?.start(fresh=setupType!=null||requested)
    }
    fun back(emit:Boolean=true){if(saving)return;setupType=null;requested=false;afterSave=null;clearRevision();showing=false;offered=true;selected=null;password="";scan?.close();scan=null;if(emit)session.emit()}
    private fun verify(reuseSaved:Boolean=false){
        val endpoint=selected?:return
        val discovery=scan?:return
        if(saving||discovery.resolving||revision.isEmpty())return
        message=""
        session.diagnostic("discovery-verify:begin")
        val enteredUser=user;val enteredPassword=password
        discovery.resolve(endpoint,enteredUser,enteredPassword,{target,error->checkingSaved=false;selected=target;message=error;session.diagnostic(if(reuseSaved)"discovery-verify:credentials-required" else "discovery-verify:auth_failed")},{
            checkingSaved=false
            message=discovery.message
            session.diagnostic(if(discovery.needsRescan)"discovery-verify:rescan" else "discovery-verify:unavailable")
        },reuseSaved=reuseSaved,revision=revision){verified->
            if(!verified.confirmedFixed&&verified.identity.isBlank()&&automatic()){
                message="未取得設備識別，已保留原連線設定，請重新搜尋。"
                checkingSaved=true
                session.emit()
                return@resolve
            }
            session.diagnostic("discovery-save:begin")
            selected=verified;saving=true;message="連線可用，正在儲存…";session.emit()
            val body=obj("reuseSaved" to reuseSaved,"confirmedFixed" to verified.confirmedFixed,"activateRemote" to (setupType!=null),"protocol" to NativeDiscovery.protocolKey(verified.type),"url" to verified.url,"identity" to verified.identity,"user" to enteredUser,"password" to enteredPassword,"revision" to revision).toString()
            Thread({
                val ok=try{session.api.fork().use{it.post("discovery-save",body)};true}catch(_:Exception){false}
                session.execute{if(!closed){
                    session.diagnostic(if(ok)"discovery-save:ok" else "discovery-save:failed")
                    saving=false;if(ok){session.status=if(verified.confirmedFixed||verified.identity.isEmpty())"已儲存固定地址與帳密，保留原有追蹤偏好。" else "連線驗證成功，地址與帳密已儲存。";val done=afterSave;back(false);if(done!=null)done() else session.emit()}else{message="連線可用，但儲存失敗或設定已變更。請取消後從設定頁確認，未自動覆蓋。";session.emit()}}}
            },"native-connection-save").apply{isDaemon=true;start()}
        }
    }
    fun model():JSONObject? {
        if(!showing)return null
        val discovery=scan?:return null
        val busy=saving||discovery.resolving
        val endpoint=selected
        val nodes=mutableListOf(c.node("connection:title","text",if(endpoint==null)discovery.dialogTitle else "${endpoint.type} 連線設定"))
        if(endpoint==null){
            if(discovery.running)nodes+=c.node("connection:scan","loading",discovery.message)
            nodes+=c.node("connection:hint","text","選擇設備後會先核對已儲存的連線，驗證成功才儲存。")
            val matches=discovery.matchedEndpoints()
            if(!discovery.running && matches.isEmpty()){
                nodes+=c.node("connection:empty","text",if(discovery.failed)discovery.message else "沒有找到服務，請確認手機與伺服器連到同一個區域網路。")
            }
            if(matches.isNotEmpty()){
                val rows=matches.mapIndexed{index,item->
                    c.group("connection:row:${item.url}","setting",listOf(
                        c.button("connection:choose:${item.url}","選擇此設備"){
                            c.forgetPrefix("connection:user");c.forgetPrefix("connection:password")
                            selected=item;user="";password="";message=""
                            loadRevision()
                        }.put("navigation",true)
                    ),item.title)
                        .put("iconKey",NativeDiscovery.iconKey(item.type))
                        .put("detail",item.url)
                        .put("translateDetail",false)
                        .put("first",index==0)
                        .put("last",index==matches.lastIndex)
                }
                nodes+=c.group("connection:results","settings-section",rows)
            }
        }else{
            nodes+=c.node("connection:url","text",endpoint.url).put("translate",false)
            nodes+=c.node("connection:message",if(busy||revisionLoading)"loading" else "text",if(discovery.needsRescan) "設定未儲存。"+discovery.message else if(discovery.resolving||message.isEmpty()||discovery.endpoints.none{it.url==endpoint.url})discovery.message else message)
            if(discovery.routeConflict===endpoint){
                nodes+=c.node("connection:fixed-warning","text",endpoint.fixedWarning)
                nodes+=c.button("connection:fixed","確認使用此固定地址",busy){
                    if(showing&&scan===discovery&&selected===endpoint&&discovery.routeConflict===endpoint&&!saving&&!discovery.resolving){
                        selected=endpoint.fixedAddress()
                        verify()
                    }
                }
            }
            if(discovery.needsRescan&&!busy&&discovery.routeConflict==null){
                nodes+=c.button("connection:manual","手動驗證此設備"){
                    discovery.allowManualEntry()
                    checkingSaved=false
                    message="請確認設備後輸入帳密。"
                    session.emit()
                }
            }
            if(!discovery.needsRescan){
                if(!busy&&!endpoint.confirmedFixed&&endpoint.identity.isNotBlank()){
                    nodes+=c.node("connection:tracking","text","若已開啟自動追蹤，驗證並儲存後會依設備識別追蹤地址。")
                }
                if(!busy&&!revisionLoading&&revision.isEmpty()){
                    nodes+=c.button("connection:retry-rev","重試讀取設定"){loadRevision()}
                }
                if(!checkingSaved)nodes+=c.input("connection:user","帳號",user){user=it}.put("credentialType","username").put("disabled",busy)
                if(!checkingSaved)nodes+=c.input("connection:password","密碼",password){password=it}.put("credentialType","password").put("password",true).put("disabled",busy)
                if(!checkingSaved&&!busy&&discovery.endpoints.none{it.url==endpoint.url}){
                    discovery.endpoints.forEach{share->nodes+=c.button("connection:share:${share.url}","${share.title}\n${share.url}"){selected=share;verify()}.put("literalLabel",true).put("navigation",true)}
                }
            }
        }
        val actionButtons=if(endpoint==null||discovery.needsRescan||checkingSaved) listOf(
            c.button("connection:retry","重新搜尋",busy||discovery.running||revisionLoading){rescan()},
            c.button("connection:cancel","取消",saving){back()}
        )
        else listOf(
            c.button("connection:back-list","返回列表",busy){clearRevision();selected=null;password="";message="";session.emit()},
            c.button("connection:verify","驗證並儲存",busy||revision.isEmpty()){verify()}.put("materialPrimary",true)
        )
        nodes+=c.group("connection:actions","row",actionButtons).put("dialogAction",true)
        return obj("id" to c.bind("connection:dialog"){_,_,_->back()},"nodes" to arr(nodes))
    }
    override fun close(){closed=true;clearRevision();showing=false;password="";scan?.close();scan=null}
}
