package io.github.yawasau.speedbackup.webview

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.activity.ComponentActivity
import androidx.compose.foundation.layout.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.preferredFrameRate
import androidx.compose.ui.FrameRateCategory
import androidx.compose.ui.draw.drawWithCache
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import top.yukonga.miuix.kmp.basic.CircularProgressIndicator as MiuixCircularProgressIndicator
import top.yukonga.miuix.kmp.basic.ProgressIndicatorColors as MiuixProgressIndicatorColors
import androidx.compose.ui.graphics.rememberGraphicsLayer
import androidx.compose.ui.draw.drawWithContent
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.luminance
import androidx.compose.ui.graphics.layer.drawLayer
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.layout.LayoutCoordinates
import androidx.compose.ui.layout.onGloballyPositioned
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.ComposeView
import androidx.compose.ui.platform.ViewCompositionStrategy
import com.kyant.backdrop.catalog.components.GlassMaterial
import org.json.JSONObject
import kotlinx.coroutines.isActive

internal fun nativeDocumentRoute(data:JSONObject?):String = data?.let {
        it.optJSONObject("picker")?.let{picker->"picker:"+picker.getString("session")} ?: it.optString("sectionRoute").takeIf{key->key.isNotEmpty()} ?: it.optJSONObject("menu")?.let{menu->"menu:"+menu.optString("title")}
            ?:it.optJSONObject("screen")?.let{screen->screen.optString("key")} ?:"picker"
    }?:""

// A pointer can go down on the revealed Functions tab before its live
// document arrives. Keep the composition for a matching preview only.
// Never copy controls, action IDs or dispatchers from the previous session.
private class MenuPresentation {
    private var epoch=""
    private var key=""
    private var preview:List<String>?=null

    fun resolve(next:String,tab:List<String>?,active:Boolean):String =
        if(epoch==next || (active && tab!=null && preview==tab)) key else next

    fun commit(next:String,presentation:String,tab:List<String>?,active:Boolean) {
        epoch=next
        key=presentation
        preview=if(active)null else tab
    }
}

// Consume only the live document, never an animated page or back preview.
// Keep counters (no message text) across activity recreation on the UI thread.
internal object NativeMenuFeedback {
    private val seen=linkedMapOf<String,Pair<Long,Long>>()
    fun take(epoch:String,statusId:Long,status:String,monitorId:Long,monitor:String,inline:Boolean):String {
        val (lastStatus,lastMonitor)=seen[epoch] ?: (0L to 0L)
        if(statusId<=lastStatus && monitorId<=lastMonitor)return ""
        seen[epoch]=maxOf(lastStatus,statusId) to maxOf(lastMonitor,monitorId)
        if(seen.size>32)seen.remove(seen.keys.first())
        if(inline)return ""
        return listOfNotNull(status.takeIf{statusId>lastStatus && it.isNotBlank()},
            monitor.takeIf{monitorId>lastMonitor && it.isNotBlank()}).joinToString("\n")
    }
}

/** Semantic documents only; scrolling, geometry and hit testing belong to Compose. */
class NativeChrome(activity:ComponentActivity,private val dispatch:Action) {
    init { NativeUserWallpaper.initialize() }
    fun interface Action { fun invoke(id:String,epoch:String) }
    private var state by mutableStateOf<JSONObject?>(null)
    private var contentSignature=""
    private var promptBackground by mutableStateOf<Prepared?>(null)
    private var navigationGeneration by mutableIntStateOf(0)
    private var navMoving by mutableStateOf(false)
    private var menuHandoff by mutableStateOf(false)
    private var handoffTerminal:Prepared?=null
    fun hasContent():Boolean=state!=null
    private var restoredParent by mutableStateOf<Prepared?>(null)
    private var menuReturnRoute=""
    fun resetNavigationHistory(){restoredParent=null;menuReturnRoute="";navigationGeneration++}
    private var uiMoving by mutableStateOf(false)
    private val composeView=ComposeView(activity).apply {
        setViewCompositionStrategy(ViewCompositionStrategy.DisposeOnViewTreeLifecycleDestroyed)
        setContent {
            var resumed by remember { mutableStateOf(activity.lifecycle.currentState.isAtLeast(androidx.lifecycle.Lifecycle.State.RESUMED)) }
            var presentationVisible by remember { mutableStateOf(activity.lifecycle.currentState.isAtLeast(androidx.lifecycle.Lifecycle.State.STARTED)) }
            DisposableEffect(activity) {
                val observer=androidx.lifecycle.LifecycleEventObserver { _,_ -> resumed=activity.lifecycle.currentState.isAtLeast(androidx.lifecycle.Lifecycle.State.RESUMED);presentationVisible=activity.lifecycle.currentState.isAtLeast(androidx.lifecycle.Lifecycle.State.STARTED) }
                activity.lifecycle.addObserver(observer)
                onDispose { activity.lifecycle.removeObserver(observer) }
            }

            LaunchedEffect(Unit){NativeUserWallpaper.load(activity)}
            val customWallpaper=NativeUserWallpaper.rendered.takeIf{NativeUserWallpaper.enabled}
            val skyLayer=rememberGraphicsLayer()
            var skyCoordinates by remember { mutableStateOf<LayoutCoordinates?>(null) }
            val backdrop=remember(skyLayer){GlassWindowBackdrop(skyLayer){skyCoordinates}}
            val data=state
            data?.optJSONObject("menu")?.let { menu ->
                val statusId=menu.optLong("statusEvent")
                val monitorId=menu.optLong("monitorEvent")
                val epoch=data.getString("epoch")
                LaunchedEffect(epoch,statusId,monitorId,resumed,menuHandoff) {
                    if(!resumed || menuHandoff || data.optBoolean("menuHandoff"))return@LaunchedEffect
                    val inline=data.optInt("selected")==0 && !menu.optBoolean("themePage")
                    val message=NativeMenuFeedback.take(epoch,statusId,menu.optString("status"),
                        monitorId,NativeLanguage.text(activity,menu.optString("monitorStatus")),inline)
                    if(message.isNotEmpty())android.widget.Toast.makeText(activity,message,android.widget.Toast.LENGTH_SHORT).show()
                }
            }
            LaunchedEffect(menuHandoff,data?.optString("epoch"),data?.optLong("handoffDeadline")) {
                if(menuHandoff) {
                    // Match the session's bounded host-navigation wait. If the host
                    // never replaces the menu, expose the real terminal state.
                    val deadline=data?.optLong("handoffDeadline")?:0L
                    kotlinx.coroutines.delay((deadline-android.os.SystemClock.elapsedRealtime()).coerceIn(0L,HOST_HANDOFF_TIMEOUT_MS))
                    handoffTerminal?.let { currentPrepared=it }
                    handoffTerminal=null;menuHandoff=false
                }
            }
            val returnDeadline=if(data?.optBoolean("returningToMenu")==true)data.optLong("handoffDeadline") else 0L
            var showReturnStatus by remember(data?.optString("epoch"),returnDeadline){mutableStateOf(false)}
            LaunchedEffect(data?.optString("epoch"),returnDeadline){
                if(returnDeadline==0L)return@LaunchedEffect
                kotlinx.coroutines.delay(180)
                val remaining=returnDeadline-android.os.SystemClock.elapsedRealtime()
                if(remaining>0){
                    showReturnStatus=true
                    kotlinx.coroutines.delay(remaining)
                    showReturnStatus=false
                }
            }
            val prompt=data?.optBoolean("prompt")==true
            val readingBeforeHandoff=data?.optBoolean("readingSsaid")==true && data.optLong("handoffDeadline")==0L
            val base=if(prompt)promptBackground else currentPrepared
            val baseData=base?.data?:data
            LaunchedEffect(customWallpaper,NativeUserWallpaper.committedOpacity,data?.optBoolean("fontAdaptive"),data?.optString("epoch")){
                if(data?.optBoolean("fontAdaptive")==true)dispatch.invoke("native:refresh",data.optString("epoch"))
            }
            var exportEpoch by androidx.compose.runtime.saveable.rememberSaveable { mutableStateOf("") }
            val logExporter=androidx.activity.compose.rememberLauncherForActivityResult(androidx.activity.result.contract.ActivityResultContracts.CreateDocument("application/x-tar")){uri->
                dispatch.invoke("diagnostic-export:"+(uri?.toString()?:""),exportEpoch)
            }
            var launchedExport by androidx.compose.runtime.saveable.rememberSaveable { mutableStateOf("") }
            LaunchedEffect(data?.optString("diagnosticExportRequest")){
                val request=data?.optString("diagnosticExportRequest").orEmpty()
                if(request.isNotEmpty()&&request!=launchedExport){
                    launchedExport=request;exportEpoch=data?.optString("epoch").orEmpty()
                    logExporter.launch("SpeedBackup_debug_${System.currentTimeMillis()}.tar")
                }
            }
            var settingsTransferEpoch by androidx.compose.runtime.saveable.rememberSaveable { mutableStateOf("") }
            val settingsExporter=androidx.activity.compose.rememberLauncherForActivityResult(androidx.activity.result.contract.ActivityResultContracts.CreateDocument("application/json")){uri->
                dispatch.invoke("settings-export:"+(uri?.toString()?:""),settingsTransferEpoch)
            }
            var launchedSettingsExport by androidx.compose.runtime.saveable.rememberSaveable { mutableStateOf("") }
            LaunchedEffect(data?.optString("settingsExportRequest")){
                val request=data?.optString("settingsExportRequest").orEmpty()
                if(request.isNotEmpty()&&request!=launchedSettingsExport){
                    launchedSettingsExport=request;settingsTransferEpoch=data?.optString("epoch").orEmpty()
                    settingsExporter.launch("SpeedBackup_settings_${System.currentTimeMillis()}.json")
                }
            }
            val settingsImporter=androidx.activity.compose.rememberLauncherForActivityResult(androidx.activity.result.contract.ActivityResultContracts.OpenDocument()){uri->
                dispatch.invoke("settings-import:"+(uri?.toString()?:""),settingsTransferEpoch)
            }
            var launchedSettingsImport by androidx.compose.runtime.saveable.rememberSaveable { mutableStateOf("") }
            LaunchedEffect(data?.optString("settingsImportRequest")){
                val request=data?.optString("settingsImportRequest").orEmpty()
                if(request.isNotEmpty()&&request!=launchedSettingsImport){
                    launchedSettingsImport=request;settingsTransferEpoch=data?.optString("epoch").orEmpty()
                    settingsImporter.launch(arrayOf("application/json","text/plain","application/octet-stream","*/*"))
                }
            }
            val moving=uiMoving||navMoving
            val glassControls=remember(data?.optString("epoch")) { GlassMaterial.Controls(data?.optInt("glassLight",100)?:100,data?.optInt("glassTransparency",100)?:100,data?.optInt("glassRefraction",100)?:100,data?.optBoolean("glassAdaptive")==true,data?.optInt("glassBlurStrength",100)?:100) }
            LaunchedEffect(data?.optInt("glassLight",100),glassControls.editing,glassControls.pending){if(!glassControls.editing&&!glassControls.pending)glassControls.light=(data?.optInt("glassLight",100)?:100).coerceIn(0,100).toFloat()}
            LaunchedEffect(data?.optInt("glassTransparency",100),glassControls.editing,glassControls.pending){if(!glassControls.editing&&!glassControls.pending)glassControls.transparency=(data?.optInt("glassTransparency",100)?:100).coerceIn(0,100).toFloat()}
            LaunchedEffect(glassControls,data?.optInt("glassBlurStrength",100),glassControls.editing,glassControls.pending){if(!glassControls.editing&&!glassControls.pending)glassControls.blurStrength=(data?.optInt("glassBlurStrength",100)?:100).coerceIn(0,100).toFloat()}
            LaunchedEffect(data?.optInt("glassRefraction",100),glassControls.editing,glassControls.pending){if(!glassControls.editing&&!glassControls.pending)glassControls.refraction=(data?.optInt("glassRefraction",100)?:100).coerceIn(0,100).toFloat()}
            SideEffect{glassControls.adaptive=data?.optBoolean("glassAdaptive")==true}
            val background=Color(data?.optLong("background",0xff151c30L)?.toInt()?:0xff151c30.toInt())
            val initialLuminance=remember(customWallpaper,background,NativeUserWallpaper.transparency,NativeUserWallpaper.dim,data?.optLong("foreground")){
                if(customWallpaper==null)background.red*.2126f+background.green*.7152f+background.blue*.0722f
                else {
                    var sum=0.0
                    for(y in 0..4)for(x in 0..4){val pixel=customWallpaper.getPixel((customWallpaper.width-1)*x/4,(customWallpaper.height-1)*y/4);sum+=.2126*((pixel shr 16)and 255)+.7152*((pixel shr 8)and 255)+.0722*(pixel and 255)}
                    val opacity=NativeUserWallpaper.transparency/100f
                    val original=(sum/(25*255)).toFloat()*opacity+(background.red*.2126f+background.green*.7152f+background.blue*.0722f)*(1f-opacity)
                    val overlay=if(Color(data?.optLong("foreground",0xffffffffL)?.toInt()?:-1).red>.5f)0f else 1f
                    val dim=NativeUserWallpaper.dim/100f*opacity
                    original*(1f-dim)+overlay*dim
                }
            }
            val chromeContext=androidx.compose.ui.platform.LocalContext.current
            var today by remember { mutableStateOf(ConsoleHoliday.detectToday()) }
            val holidayPrefs=remember(chromeContext){
                chromeContext.getSharedPreferences("native_holiday_v1",android.content.Context.MODE_PRIVATE)
            }
            var holidayChoice by remember(holidayPrefs) {
                val saved=holidayPrefs.getString("choice",HOLIDAY_AUTO)
                mutableStateOf(saved?.takeIf { id -> id==HOLIDAY_AUTO || id==HOLIDAY_OFF || ConsoleHoliday.entries.any { it.name==id } } ?: HOLIDAY_AUTO)
            }
            val holiday=activeHoliday(holidayChoice,today)
            val chooseHoliday: (String) -> Unit = remember(holidayPrefs) {
                { id ->
                    holidayPrefs.edit().putString("choice",id).apply()
                    holidayChoice=id
                }
            }
            var clockRevision by remember { mutableStateOf(0) }
            LaunchedEffect(resumed,clockRevision){
                if(!resumed)return@LaunchedEffect
                while(true){
                    val now=java.util.Calendar.getInstance()
                    today=ConsoleHoliday.detectToday(now)
                    now.add(java.util.Calendar.DATE,1)
                    now.set(java.util.Calendar.HOUR_OF_DAY,0)
                    now.set(java.util.Calendar.MINUTE,0)
                    now.set(java.util.Calendar.SECOND,0)
                    now.set(java.util.Calendar.MILLISECOND,0)
                    kotlinx.coroutines.delay((now.timeInMillis-System.currentTimeMillis()).coerceAtLeast(250L))
                }
            }
            var powerSaveMode by remember(chromeContext){
                mutableStateOf(runCatching{chromeContext.getSystemService(android.os.PowerManager::class.java)?.isPowerSaveMode==true}.getOrDefault(false))
            }
            DisposableEffect(chromeContext){
                val pm=chromeContext.getSystemService(android.os.PowerManager::class.java)
                val filter=android.content.IntentFilter(android.os.PowerManager.ACTION_POWER_SAVE_MODE_CHANGED).apply{
                    addAction(android.content.Intent.ACTION_DATE_CHANGED)
                    addAction(android.content.Intent.ACTION_TIME_CHANGED)
                    addAction(android.content.Intent.ACTION_TIMEZONE_CHANGED)
                }
                val rx=object:android.content.BroadcastReceiver(){
                    override fun onReceive(c:android.content.Context?,intent:android.content.Intent?){
                        if(intent?.action!=android.os.PowerManager.ACTION_POWER_SAVE_MODE_CHANGED){
                            today=ConsoleHoliday.detectToday()
                            clockRevision++
                        }
                        powerSaveMode=runCatching{pm?.isPowerSaveMode==true}.getOrDefault(false)
                    }
                }
                val registered=runCatching{
                    if(android.os.Build.VERSION.SDK_INT>=33) chromeContext.registerReceiver(rx,filter,android.content.Context.RECEIVER_NOT_EXPORTED)
                    else @Suppress("DEPRECATION") chromeContext.registerReceiver(rx,filter)
                    true
                }.getOrDefault(false)
                onDispose{ if(registered) runCatching{chromeContext.unregisterReceiver(rx)} }
            }
            val consoleStatus=data?.optJSONObject("screen")?.takeIf{it.optString("key")=="console"}?.optJSONArray("nodes")?.optJSONObject(0)
            val consoleTaskActive=consoleStatus!=null&&consoleStatus.optBoolean("consoleFixed")&&!consoleStatus.optBoolean("ended")&&!consoleStatus.optBoolean("pendingComplete")
            val pauseAnimatedBg=data?.optBoolean("reducedMotion")==true||powerSaveMode||consoleTaskActive
            val accent=Color(data?.optLong("accent",0xff96bdffL)?.toInt()?:0xff96bdff.toInt())
            val crimson=holiday==null && customWallpaper==null && data?.optString("theme")=="crimson"
            val eyeActive=crimson && resumed && !pauseAnimatedBg
            val gaze=if(eyeActive) remember { CrimsonGaze() } else null
            val dynamicGlassBackground=!pauseAnimatedBg&&(holiday!=null||customWallpaper==null&&(crimson||data?.optBoolean("nativeNightSky")==true||data?.optBoolean("nativeSky")==true))
            LaunchedEffect(glassControls,glassControls.adaptive,glassControls.light,data?.optBoolean("glassContent"),resumed,moving,customWallpaper,dynamicGlassBackground){
                if(!com.kyant.backdrop.isRuntimeShaderSupported()&&glassControls.adaptive&&resumed&&!moving){
                    kotlinx.coroutines.delay(80)
                    glassControls.sampleTick++
                    if(dynamicGlassBackground)while(kotlinx.coroutines.currentCoroutineContext().isActive){kotlinx.coroutines.delay(1500);glassControls.sampleTick++}
                }
            }
            Box(Modifier.fillMaxSize().crimsonTracking(gaze).then(if(moving)Modifier.preferredFrameRate(FrameRateCategory.High) else Modifier)) {
                Box(Modifier.fillMaxSize().onGloballyPositioned{skyCoordinates=it}.drawWithContent {
                    skyLayer.record { this@drawWithContent.drawContent() }
                    drawLayer(skyLayer)
                }) {
                    if(customWallpaper!=null)
                        Box(Modifier.fillMaxSize().background(background)){
                            androidx.compose.foundation.Image(customWallpaper.asImageBitmap(),null,Modifier.fillMaxSize(),alpha=NativeUserWallpaper.transparency/100f,contentScale=androidx.compose.ui.layout.ContentScale.Crop)
                        }
                    else if(holiday!=null) Box(Modifier.fillMaxSize().background(background))
                    else if(crimson)
                        NativeCrimsonEye(Modifier.fillMaxSize(),gaze,eyeActive)
                    else if(data?.optBoolean("nativeSky")==true)
                        NativeSky(Modifier.fillMaxSize(),resumed&&!pauseAnimatedBg)
                    else if(data?.optBoolean("nativeNightSky")==true)
                        NativeNightSky(Modifier.fillMaxSize(),resumed&&!pauseAnimatedBg)
                    else Box(Modifier.fillMaxSize().background(background))
                    // The console hosts the same effect inside its log area. Never run two engines.
                    if(consoleStatus==null)holiday?.let{day->
                        NativeConsoleAmbientCanvas(ConsoleAmbientMode.Holiday(day),0f,initialLuminance<0.5f,
                            customWallpaper!=null,resumed&&!pauseAnimatedBg,Modifier.fillMaxSize())
                    }
                    // Record the same dimmed wallpaper that the page displays.
                    // Glass refraction and luminance must not sample the undimmed photo.
                    if(customWallpaper!=null)androidx.compose.foundation.Canvas(Modifier.fillMaxSize()){
                        val foreground=Color(data?.optLong("foreground",0xffffffffL)?.toInt()?:-1)
                        drawRect((if(foreground.red>.5f)Color.Black else Color.White).copy(alpha=NativeUserWallpaper.dim/100f*NativeUserWallpaper.transparency/100f))
                        // Protect black header/status-bar text on dark photos without washing
                        // out the entire wallpaper or changing the user's dim preference.
                        if(foreground.red<.5f){
                            val extent=300.dp.toPx()*(data?.optDouble("scale",1.0)?.toFloat()?:1f)
                            drawRect(androidx.compose.ui.graphics.Brush.verticalGradient(
                                0f to Color.White.copy(alpha=.76f),.65f to Color.White.copy(alpha=.76f),1f to Color.Transparent,
                                startY=0f,endY=extent))
                        }
                    }
                }
                if(data!=null) {
                    val foreground=Color(data.optLong("foreground",0xffeeeeeeL).toInt())
                    val controlForeground=Color(data.optLong("controlForeground",data.optLong("foreground")).toInt())
                    NativeAppTheme(data) {
                    CompositionLocalProvider(LocalConsoleHoliday provides holiday,LocalHolidayChoice provides holidayChoice,LocalChooseHoliday provides chooseHoliday,LocalNativeBackdrop provides backdrop,LocalNativeUiScale provides data.optDouble("scale",1.0).toFloat().coerceIn(.7f,1.5f),com.kyant.backdrop.catalog.components.LocalGlassBackgroundKey provides ("${customWallpaper?.hashCode()}:${NativeUserWallpaper.transparency}:${NativeUserWallpaper.dim}:${data.optLong("foreground")}:${data.optString("theme")}:${data.optLong("background")}:${data.optDouble("scale")}"),com.kyant.backdrop.catalog.components.LocalGlassInitialLuminance provides initialLuminance,com.kyant.backdrop.catalog.components.LocalGlassDynamicBackground provides dynamicGlassBackground,GlassMaterial.LocalActive provides (resumed&&!moving),GlassMaterial.LocalReducedMotion provides data.optBoolean("reducedMotion"),GlassMaterial.LocalControls provides glassControls,GlassMaterial.LocalBlurEnabled provides data.optBoolean("glassBlur",true)) {
                    key(navigationGeneration){NativeNavHost(nativeDocumentRoute(baseData),base?:currentPrepared!!,data.optBoolean("reducedMotion"),
                        modifier=Modifier.fillMaxSize().then(if(android.os.Build.VERSION.SDK_INT>=30)Modifier.imePadding() else Modifier),
                        onBack={dispatch.invoke("back",state?.optString("epoch").orEmpty())},root=data.optBoolean("navigationRoot"),previewBack=!prompt,boundaryBack=!prompt,backRoute=data.optString("backRoute").ifEmpty{if(data.optBoolean("returnToMenu"))restoredParent?.let{nativeDocumentRoute(it.data)}?:menuReturnRoute else ""},restoredParent=restoredParent,liveMenuInput=data.has("menu")&&!prompt&&!menuHandoff&&!readingBeforeHandoff&&!data.has("overlay"),onMotion={navMoving=it}) { prepared ->
                        val page=prepared.data
                        val interactive=LocalNativeNavigationActive.current&&!prompt&&!menuHandoff&&!readingBeforeHandoff&&!data.has("overlay")
                        val pageDispatch=if(interactive)dispatch else Action{_,_->}
                        CompositionLocalProvider(LocalNativeNavigationActive provides interactive,LocalNativePresentationVisible provides (LocalNativePresentationVisible.current&&presentationVisible)) {
                        // Give each moving page the same cached wallpaper, so transparent controls
                        // cannot expose the outgoing page's text during Miuix parallax.
                        Box(Modifier.fillMaxSize().drawWithCache{onDrawBehind{drawLayer(skyLayer)}}) {
                            page.optJSONObject("menu")?.let { menu ->
                                val owner=remember(navigationGeneration,nativeDocumentRoute(page)){ MenuPresentation() }
                                val epoch=page.getString("epoch")
                                val tab=remember(page) {
                                    if(!page.optBoolean("tabs") || nativeDocumentRoute(page)!="menu::" ||
                                        page.optBoolean("menuHandoff") || page.has("overlay") || page.optBoolean("prompt")) null
                                    else when(page.optInt("selected")) {
                                        2 -> listOf("settings")
                                        1 -> if(menu.has("actionGroup")) null else buildList {
                                            add("functions")
                                            for(row in menu.getJSONArray("choices").modelObjects()) {
                                                add(row.optString("kind"))
                                                add(row.optString("label"))
                                                add(row.optString("iconKey"))
                                                add(row.optString("navigation"))
                                                add(row.optString("usesBackupSource"))
                                            }
                                        }
                                        else -> null
                                    }
                                }
                                val active=LocalNativeNavigationActive.current && !prompt && !menuHandoff && !readingBeforeHandoff
                                val presentation=owner.resolve(epoch,tab,active)
                                SideEffect { owner.commit(epoch,presentation,tab,active) }
                                key(presentation){NativeMainMenu(menu,page,backdrop,pageDispatch){uiMoving=it}}
                            }
                            page.optJSONObject("screen")?.takeUnless{prompt&&base==null}?.let { screen ->
                                key(page.getString("epoch")) { NativeDocument(screen,page,prepared.logs,backdrop,resumed,pageDispatch,powerSaveMode){uiMoving=it} }
                            }
                            page.optJSONObject("speedtest")?.let { st ->
                                key(page.getString("epoch")) { NativeSpeedTestView(st,page,backdrop,resumed,pageDispatch) }
                            }
                            page.optJSONObject("schedule")?.let { sched ->
                                key(page.getString("epoch")) { NativeScheduleView(sched,page,backdrop,pageDispatch) }
                            }
                            page.optJSONObject("picker")?.let { picker ->
                                val density=androidx.compose.ui.platform.LocalDensity.current
                                val pickerCard=Color(page.optLong("cardColor",0xff242424L).toInt())
                                val pickerInk=Color(page.optLong("controlForeground",page.optLong("foreground",0xffeeeeeeL)).toInt())
                                val pickerBgMod=Modifier.drawWithCache{onDrawBehind{drawLayer(skyLayer)}}
                                CompositionLocalProvider(LocalNativeUiScale provides 1f,androidx.compose.ui.platform.LocalDensity provides androidx.compose.ui.unit.Density(density.density,density.fontScale*page.optDouble("scale",1.0).toFloat().coerceIn(.7f,1.5f))){ NativePathPicker(picker,Color(page.optLong("foreground",0xffeeeeeeL).toInt()),background,accent,page.optString("uiStyle"),page.optBoolean("reducedMotion"),resumed,cardColor=pickerCard,controlForeground=pickerInk,pageBackdrop=pickerBgMod){id->pageDispatch.invoke(id,page.getString("epoch"))} } }
                        }
                    }}}
                    val overlay=if(prompt)data.optJSONObject("screen") else data.optJSONObject("overlay")
                    overlay?.let{screen->key(data.getString("epoch"),screen.getString("key")){NativeDocument(screen,data,emptyList(),backdrop,resumed,dispatch){uiMoving=it}}}
                    val wantLoadingPill=(menuHandoff || readingBeforeHandoff || showReturnStatus) && (showReturnStatus || data.optBoolean("openingChoice"))
                    var showLoadingPill by remember { mutableStateOf(false) }
                    LaunchedEffect(wantLoadingPill) {
                        if(wantLoadingPill) {
                            kotlinx.coroutines.delay(250)
                            showLoadingPill=true
                        } else {
                            showLoadingPill=false
                        }
                    }
                    if(menuHandoff || readingBeforeHandoff || showReturnStatus)Box(Modifier.fillMaxSize().pointerInput(Unit){
                        awaitPointerEventScope { while(true)awaitPointerEvent().changes.forEach{it.consume()} }
                    },contentAlignment=androidx.compose.ui.Alignment.BottomCenter){
                        androidx.compose.animation.AnimatedVisibility(
                            visible=showLoadingPill,
                            enter=androidx.compose.animation.fadeIn()+androidx.compose.animation.slideInVertically{it/2},
                            exit=androidx.compose.animation.fadeOut(),
                            modifier=Modifier.padding(bottom=104.dp,start=20.dp,end=20.dp)
                        ){
                            val material=LocalNativeMaterial.current
                            val cardBg=if(material)androidx.compose.material3.MaterialTheme.colorScheme.surfaceBright else Color(data.optLong("cardColor",data.optLong("background",0xff242424L)).toInt())
                            val cardInk=if(material)androidx.compose.material3.MaterialTheme.colorScheme.onSurface else Color(data.optLong("controlForeground",data.optLong("foreground",0xffeeeeeeL)).toInt())
                            val pillBorder=if(cardInk.luminance()>.5f)Color.White.copy(alpha=.12f) else Color.Black.copy(alpha=.08f)
                            val pillShape=androidx.compose.foundation.shape.RoundedCornerShape(999.dp)
                            Row(
                                Modifier.background(cardBg,pillShape)
                                    .border(1.dp,pillBorder,pillShape)
                                    .padding(horizontal=18.dp,vertical=10.dp),
                                verticalAlignment=androidx.compose.ui.Alignment.CenterVertically,
                                horizontalArrangement=androidx.compose.foundation.layout.Arrangement.spacedBy(10.dp)
                            ){
                                val animate=resumed&&!data.optBoolean("reducedMotion")
                                if(animate&&material)androidx.compose.material3.CircularProgressIndicator(modifier=Modifier.size(18.dp),strokeWidth=2.2.dp)
                                else if(animate)MiuixCircularProgressIndicator(progress=null,size=18.dp,
                                    colors=MiuixProgressIndicatorColors(accent,accent.copy(alpha=.4f),accent.copy(alpha=.16f)))
                                androidx.compose.foundation.text.BasicText(
                                    when {
                                        showReturnStatus -> NativeLanguage.text(activity,"正在返回選單…")
                                        data.optBoolean("readingSsaid") -> NativeLanguage.text(activity,"正在讀取 SSAID 備份清單…")
                                        else -> NativeLanguage.openingText()
                                    },
                                    style=nativeTextStyle(color=cardInk,fontSize=13.sp,fontWeight=androidx.compose.ui.text.font.FontWeight.Medium)
                                )
                            }
                        }
                    }
                    }
                    }
                }
            }
        }
    }
    val view=android.widget.FrameLayout(activity).apply{addView(composeView,android.widget.FrameLayout.LayoutParams(-1,-1))}
    fun clear(){restoredParent=null;menuReturnRoute="";navigationGeneration++;navMoving=false;uiMoving=false;menuHandoff=false;handoffTerminal=null;state=null;currentPrepared=null;contentSignature="";promptBackground=null}
    data class Prepared(val data:JSONObject,val signature:String,val logs:List<NativeLogChunk>,val sequence:Long)
    companion object {
        /** Called only on the bounded model worker. Invalid models are rejected before rendering. */
        @JvmStatic fun prepare(next:JSONObject,viewportWidth:Int,density:Float,logTextSize:Float,cache:NativeLogCache):Prepared {
            require(viewportWidth in 1..65536&&density.isFinite()&&density>0f&&logTextSize.isFinite()&&logTextSize>0f)
            require(listOf("menu","screen","picker","speedtest","schedule").count{next.optJSONObject(it)!=null}==1)
            require((next.optJSONArray("body")?.length()?:0)==0)
            validateNativeMenu(next.optJSONObject("menu"))
            validateNativeDocument(next.optJSONObject("screen"))
            validateNativeDocument(next.optJSONObject("overlay"))
            val buttons=next.getJSONArray("buttons");require(buttons.length() in 0..4)
            val allowed=setOf("nav-home","nav-actions","nav-style","cancel","save","continue","stop","close")
            for(i in 0 until buttons.length()) {
                val button=buttons.getJSONObject(i)
                require(button.getString("id") in allowed&&button.getString("label").length in 1..128)
            }
            require(next.getString("epoch").length in 1..80)
            require(next.optString("sectionRoute").length<=512)
        next.optJSONObject("picker")?.let { picker ->
            require(picker.getString("session").length in 1..80)
            for(key in listOf("title","path","parent","error"))require(picker.getString(key).length<=8192)
            val entries=picker.getJSONArray("entries");require(entries.length()<=20000)
            for(i in 0 until entries.length()) { val item=entries.getJSONObject(i);require(item.getString("path").length<=8192&&item.getString("name").length<=8192) }
            val selected=picker.getJSONArray("selected");require(selected.length()<=256)
            for(i in 0 until selected.length())require(selected.getString(i).length<=8192)
        }
            val sequence=next.optLong("seq",0);next.remove("seq")
            val logs=ArrayList<NativeLogRow>()
            val logInk=Color(next.optLong("controlForeground",next.optLong("foreground",0xFFE2E8F0L)).toInt())
            cache.begin(next.getString("epoch"),logInk,(viewportWidth-56*density).toInt().coerceAtLeast(1),logTextSize)
            next.optJSONObject("screen")?.takeIf{it.optString("key")=="console"}?.let { screen ->
                val nodes=screen.getJSONArray("nodes");val controls=org.json.JSONArray()
                for(i in 0 until nodes.length()) {
                    val node=nodes.getJSONObject(i)
                    if(node.getString("kind")=="log")logs.add(cache.row(node)) else controls.put(node)
                }
                screen.put("nodes",controls)
            }
            cache.retain(logs.map{it.id}.toSet())
            return Prepared(next,next.toString(),chunkNativeLogs(logs,(4*density).toInt()),sequence)
        }
    }
    private var currentPrepared by mutableStateOf<Prepared?>(null)
    fun applyPrepared(prepared:Prepared,parent:Prepared?):Boolean {
        restoredParent=parent
        // Preserve the actual main-menu destination across preparation/log pages in
        // this Binder lifetime: managed selectors still cancel to that same menu.
        // Console Back itself never uses it. Rebind/clear resets this cached target.
        val incoming=prepared.data
        // Never overwrite a live menu's cached navigation entry with the
        // temporary disabled controls/status produced by successful submission.
        // The session remains finished; this changes presentation only.
        val previous=currentPrepared
        val holdMenu=incoming.optBoolean("menuHandoff")&&previous!=null&&
            !previous.data.optBoolean("menuHandoff")&&previous.data.optString("epoch")==incoming.optString("epoch")&&
            nativeDocumentRoute(previous.data)==nativeDocumentRoute(incoming)
        menuHandoff=holdMenu
        handoffTerminal=if(holdMenu)prepared else null
        if(incoming.optBoolean("prompt")){
            if(state?.optBoolean("prompt")!=true)promptBackground=currentPrepared
        }else promptBackground=null
        if(incoming.optJSONObject("menu")!=null)
            menuReturnRoute=nativeDocumentRoute(incoming)
        // Log rows are extracted before the JSON signature is computed. Compare
        // the cached immutable chunks too, or log-only updates are discarded.
        if(prepared.signature!=contentSignature||prepared.logs!=currentPrepared?.logs){
            contentSignature=prepared.signature
            if(!holdMenu)currentPrepared=prepared
            state=prepared.data
        }
        return true
    }

}
