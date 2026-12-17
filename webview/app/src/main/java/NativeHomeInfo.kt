package io.github.yawasau.speedbackup.webview

import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.foundation.background
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.clickable
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicText
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.luminance
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.launch
import org.json.JSONObject

internal val nativeHomeIconLabels=mapOf(
    "品牌" to "brand",
    "型號" to "model",
    "閃存" to "storage",
    "快閃記憶體" to "storage",
    "闪存" to "storage",
    "硬盘" to "storage",
    "存儲" to "storage",
    "處理器" to "processor",
    "記憶體" to "memory",
    "Android" to "android",
    "系統" to "system",
    "系统" to "system",
    "核心" to "kernel",
    "SELinux" to "selinux",
    "掛載環境" to "storage-namespace",
    "挂载环境" to "storage-namespace",
    "目前使用者" to "user",
    "執行時間" to "runtime",
    "開機時間" to "uptime",
    "深度睡眠" to "sleep",
    "備份引擎版本" to "script-version",
    "腳本版本" to "script-version",
    "管理器" to "manager",
    "busybox版本" to "busybox-version",
    "busybox路徑" to "busybox-path",
    "工作目錄" to "script-path",
    "腳本路徑" to "script-path",
    "後端路徑" to "script-path",
    "后端路径" to "script-path",
    "作者" to "author",
    "支援" to "support")
@Composable internal fun NativeHomeInfoGroup(infoRows:List<JSONObject>,card:Color,text:Color,appRootAuthorization:Boolean=false){
    // App-owned state stays reactive in Compose, not in the backend info snapshot.
    val rows=if(appRootAuthorization)infoRows+JSONObject()
        .put("label",AppRootAuthorization.title()).put("value",AppRootAuthorization.value())
        .put("iconKey","selinux") else infoRows
    val context=androidx.compose.ui.platform.LocalContext.current
    val material=LocalNativeMaterial.current
    val scale=LocalNativeUiScale.current
    fun action(index:Int): (() -> Unit)? = if(appRootAuthorization&&index==infoRows.size) ({
        (context as? android.app.Activity)?.let { AppRootAuthorization.retry(it) }
        Unit
    }) else null

    val byKey=remember(infoRows){infoRows.associateBy{it.optString("iconKey","")}}
    val isBentoDashboard=listOf("model","processor","memory","storage","kernel","selinux","uptime","sleep","script-version","manager").count{byKey.containsKey(it)}>=3
    if(isBentoDashboard){
        val brandRow=byKey["brand"]
        val modelRow=byKey["model"]
        val androidRow=byKey["android"]
        val systemRow=byKey["system"]?:rows.firstOrNull{val l=it.optString("label").trim();l=="系統"||l=="系统"}
        val processorRow=byKey["processor"]
        val memoryRow=byKey["memory"]
        val storageRow=byKey["storage"]

        val kernelRow=byKey["kernel"]
        val selinuxRow=byKey["selinux"]
        val managerRow=byKey["manager"]
        val mountRow=byKey["storage-namespace"]
        val userRow=byKey["user"]
        val rootRow=if(appRootAuthorization)rows.lastOrNull() else null

        val runtimeRow=byKey["runtime"]
        val uptimeRow=byKey["uptime"]
        val sleepRow=byKey["sleep"]

        val versionRow=byKey["script-version"]
        val busyboxVerRow=byKey["busybox-version"]
        val scriptPathRow=byKey["script-path"]?:rows.firstOrNull{val l=it.optString("label").trim();l=="後端路徑"||l=="后端路径"||l=="工作目錄"||l=="腳本路徑"}
        val busyboxPathRow=byKey["busybox-path"]?:rows.firstOrNull{val l=it.optString("label").trim();l.equals("busybox路徑",ignoreCase=true)||l.equals("busybox路径",ignoreCase=true)}

        val consumed=setOfNotNull(
            brandRow,modelRow,androidRow,systemRow,processorRow,memoryRow,storageRow,
            kernelRow,selinuxRow,managerRow,mountRow,userRow,rootRow,
            runtimeRow,uptimeRow,sleepRow,
            versionRow,busyboxVerRow,scriptPathRow,busyboxPathRow
        )
        val remaining=rows.filterNot{it in consumed}

        val colors=if(material)androidx.compose.material3.MaterialTheme.colorScheme else null
        val ink=colors?.onSurface?:text
        val muted=colors?.onSurfaceVariant?:text.copy(alpha=.65f)
        val dividerColor=ink.copy(alpha=.08f)
        val isDark=ink.luminance()>.5f
        val okFg=if(isDark)Color(0xFF34D399) else Color(0xFF059669)
        val okBg=okFg.copy(alpha=if(isDark).16f else .13f)
        val brandFg=if(material)colors!!.primary else if(isDark)Color(0xFF38BDF8) else Color(0xFF0284C7)
        val sleepGradient=Brush.horizontalGradient(listOf(brandFg,okFg))
        val rootAction:(()->Unit)?=if(appRootAuthorization) ({
            (context as? android.app.Activity)?.let { AppRootAuthorization.retry(it) }
            Unit
        }) else null
        var detailsExpanded by rememberSaveable { mutableStateOf(false) }
        val haptic=LocalHapticFeedback.current
        val blockBg=ink.copy(alpha=if(isDark).06f else .045f)

        @Composable fun DetailKvRow(label:String,value:String,mono:Boolean=false,maxLines:Int=2){
            Row(Modifier.fillMaxWidth(),verticalAlignment=Alignment.Top,horizontalArrangement=Arrangement.spacedBy(10.dp)){
                BasicText(label,style=nativeTextStyle(color=muted,fontSize=12.sp,fontWeight=FontWeight.Medium,scale=scale),maxLines=1)
                BasicText(value,Modifier.weight(1f),style=nativeTextStyle(color=ink.copy(alpha=.9f),fontSize=12.sp,fontWeight=FontWeight.Normal,scale=scale).copy(
                    fontFamily=if(mono)FontFamily.Monospace else FontFamily.Default,
                    textAlign=androidx.compose.ui.text.style.TextAlign.End
                ),maxLines=maxLines,overflow=TextOverflow.Ellipsis)
            }
        }
        @Composable fun DetailCopyBlock(label:String,value:String){
            Column(
                Modifier.fillMaxWidth().clip(RoundedCornerShape(12.dp)).background(blockBg)
                    .clickable{
                        haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                        val cm=context.getSystemService(android.content.ClipboardManager::class.java)
                        cm?.setPrimaryClip(android.content.ClipData.newPlainText(label,value))
                        android.widget.Toast.makeText(context,NativeLanguage.text(context,"已複製 $label"),android.widget.Toast.LENGTH_SHORT).show()
                    }
                    .heightIn(min=44.dp).padding(horizontal=12.dp,vertical=9.dp),
                verticalArrangement=Arrangement.spacedBy(4.dp)
            ){
                Row(Modifier.fillMaxWidth(),verticalAlignment=Alignment.CenterVertically,horizontalArrangement=Arrangement.SpaceBetween){
                    BasicText(label,style=nativeTextStyle(color=muted,fontSize=12.sp,fontWeight=FontWeight.Medium,scale=scale),maxLines=1)
                    BasicText(NativeLanguage.text(context,"點擊複製"),style=nativeTextStyle(color=brandFg,fontSize=11.sp,fontWeight=FontWeight.Medium,scale=scale),maxLines=1)
                }
                BasicText(value,style=nativeTextStyle(color=ink.copy(alpha=.92f),fontSize=12.sp,fontWeight=FontWeight.Normal,scale=scale).copy(fontFamily=FontFamily.Monospace))
            }
        }

        Column(verticalArrangement=Arrangement.spacedBy(14.dp)){
            // Bento Card 1: 裝置與環境（合併裝置規格 + 系統版本 + Android / Root 狀態膠囊）
            if(brandRow!=null||modelRow!=null||androidRow!=null||systemRow!=null||processorRow!=null||memoryRow!=null||storageRow!=null||rootRow!=null||managerRow!=null){
                val managerPrimary=managerRow?.optString("value")?.lines()?.map{it.trim()}?.firstOrNull{it.isNotEmpty()}.orEmpty()
                val rootPillText=when{
                    rootRow!=null && managerPrimary.isNotEmpty() -> "Root · $managerPrimary"
                    rootRow!=null -> "Root ${rootRow.optString("value")}"
                    managerPrimary.isNotEmpty() -> managerPrimary
                    else -> ""
                }
                NativeComponentCard(if(material)"material" else "miuix",card,ink,
                    materialContainer=if(material)colors!!.surfaceBright else Color.Unspecified){
                    Column(Modifier.fillMaxWidth().padding(horizontal=18.dp,vertical=18.dp),verticalArrangement=Arrangement.spacedBy(14.dp)){
                        Row(Modifier.fillMaxWidth(),verticalAlignment=Alignment.Top,horizontalArrangement=Arrangement.spacedBy(10.dp)){
                            Column(Modifier.weight(1f),verticalArrangement=Arrangement.spacedBy(3.dp)){
                                val rawModel=modelRow?.optString("value").orEmpty()
                                val match=Regex("""^(.+?)\s*[(（]([^()（）]+)[)）]\s*$""").matchEntire(rawModel.trim())
                                val displayModel=match?.groupValues?.get(1)?.trim()?.ifEmpty{rawModel}?:rawModel
                                val codename=match?.groupValues?.get(2)?.trim().orEmpty()
                                val brandText=brandRow?.optString("value")?.trim().orEmpty().uppercase(java.util.Locale.ROOT)
                                val topTag=listOf(brandText,codename).filter{it.isNotEmpty()}.joinToString(" · ")
                                if(topTag.isNotEmpty()){
                                    BasicText(topTag,style=nativeTextStyle(color=brandFg,fontSize=12.sp,fontWeight=FontWeight.SemiBold,scale=scale),maxLines=1,overflow=TextOverflow.Ellipsis)
                                }
                                if(displayModel.isNotEmpty()){
                                    BasicText(displayModel,style=nativeTextStyle(color=ink,fontSize=22.sp,fontWeight=FontWeight.Bold,scale=scale),maxLines=2,overflow=TextOverflow.Ellipsis)
                                }
                                if(rootPillText.isNotEmpty()){
                                    BasicText(rootPillText,Modifier.padding(top=1.dp).then(rootAction?.let{Modifier.clip(RoundedCornerShape(8.dp)).clickable{haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove);it()}.padding(vertical=4.dp)}?:Modifier),style=nativeTextStyle(color=muted,fontSize=12.sp,fontWeight=FontWeight.Medium,scale=scale),maxLines=1,overflow=TextOverflow.Ellipsis)
                                }
                                systemRow?.optString("value")?.takeIf{it.isNotBlank()}?.let{ sysVal ->
                                    BasicText(sysVal,Modifier.padding(top=1.dp),style=nativeTextStyle(color=muted,fontSize=12.sp,fontWeight=FontWeight.Normal,scale=scale),maxLines=1,overflow=TextOverflow.Ellipsis)
                                }
                            }
                            androidRow?.optString("value")?.takeIf{it.isNotBlank()}?.let{ raw ->
                                val shortVer=raw.trim().replace(Regex("""\s+SDK[:：]\s*[0-9]+""",RegexOption.IGNORE_CASE),"").trim()
                                val badgeText=if(shortVer.startsWith("Android",ignoreCase=true))shortVer else "Android $shortVer"
                                Box(Modifier.clip(RoundedCornerShape(999.dp)).background(okBg).padding(horizontal=10.dp,vertical=4.dp)){
                                    BasicText(badgeText,style=nativeTextStyle(color=okFg,fontSize=12.sp,fontWeight=FontWeight.SemiBold,scale=scale),maxLines=1)
                                }
                            }
                        }
                        if(processorRow!=null||memoryRow!=null){
                            Box(Modifier.fillMaxWidth().height(1.dp).background(dividerColor))
                            Row(Modifier.fillMaxWidth().height(IntrinsicSize.Min),verticalAlignment=Alignment.Top,horizontalArrangement=Arrangement.spacedBy(14.dp)){
                                processorRow?.let{ row ->
                                    Column(Modifier.weight(1f),verticalArrangement=Arrangement.spacedBy(5.dp)){
                                        BasicText(row.getString("label"),style=nativeTextStyle(color=muted,fontSize=12.sp,fontWeight=FontWeight.Medium,scale=scale),maxLines=1)
                                        BasicText(row.getString("value"),style=nativeTextStyle(color=ink,fontSize=14.sp,fontWeight=FontWeight.SemiBold,scale=scale),maxLines=3,overflow=TextOverflow.Ellipsis)
                                    }
                                }
                                if(processorRow!=null&&memoryRow!=null){
                                    Box(Modifier.width(1.dp).fillMaxHeight().padding(vertical=2.dp).background(dividerColor))
                                }
                                memoryRow?.let{ row ->
                                    Column(Modifier.weight(1f),verticalArrangement=Arrangement.spacedBy(5.dp)){
                                        BasicText(row.getString("label"),style=nativeTextStyle(color=muted,fontSize=12.sp,fontWeight=FontWeight.Medium,scale=scale),maxLines=1)
                                        BasicText(row.getString("value"),style=nativeTextStyle(color=ink,fontSize=14.sp,fontWeight=FontWeight.SemiBold,scale=scale),maxLines=3,overflow=TextOverflow.Ellipsis)
                                    }
                                }
                            }
                        }
                        storageRow?.let{ row ->
                            Box(Modifier.fillMaxWidth().height(1.dp).background(dividerColor))
                            Column(verticalArrangement=Arrangement.spacedBy(5.dp)){
                                BasicText(row.getString("label"),style=nativeTextStyle(color=muted,fontSize=12.sp,fontWeight=FontWeight.Medium,scale=scale),maxLines=1)
                                BasicText(row.getString("value"),style=nativeTextStyle(color=ink,fontSize=14.sp,fontWeight=FontWeight.SemiBold,scale=scale),maxLines=1,overflow=TextOverflow.Ellipsis)
                            }
                        }
                    }
                }
            }

            // Bento Card 2: 執行狀態、版本與折疊系統詳情
            val hasEngineeringDetails=selinuxRow!=null||userRow!=null||mountRow!=null||managerRow!=null||kernelRow!=null||busyboxVerRow!=null||runtimeRow!=null
            if(uptimeRow!=null||sleepRow!=null||versionRow!=null||hasEngineeringDetails){
                val sleepPct=sleepRow?.optString("value")?.let{ v ->
                    Regex("""(\d+(?:\.\d+)?)\s*%""").find(v)?.groupValues?.get(1)?.toFloatOrNull()?.div(100f)?.coerceIn(0f,1f)
                }
                val sleepPctLabel=sleepRow?.optString("value")?.let{ v ->
                    Regex("""(\d+(?:\.\d+)?)\s*%""").find(v)?.groupValues?.get(1)?.let{"$it%"}
                }
                val shortVersion="v${BuildConfig.PROJECT_BUILD}"
                val updateScope=rememberCoroutineScope()
                var showHolidays by remember { mutableStateOf(false) }
                val selectedHoliday=LocalHolidayChoice.current
                val chooseHoliday=LocalChooseHoliday.current
                NativeComponentDialog(showHolidays,if(material)"material" else "miuix",card,ink,
                    onDismissRequest={showHolidays=false},onDismissFinished={}) {
                    val maxHeight=(androidx.compose.ui.platform.LocalConfiguration.current.screenHeightDp.dp-80.dp).coerceAtLeast(180.dp)
                    Column(Modifier.fillMaxWidth().heightIn(max=maxHeight).padding(20.dp)){
                        BasicText(NativeLanguage.text(context,"節慶動畫"),style=nativeTextStyle(color=ink,fontSize=20.sp,fontWeight=FontWeight.Medium,scale=scale))
                        BasicText(NativeLanguage.text(context,"選擇會自動儲存。指定動畫只在平日顯示，節慶期間優先顯示當天的動畫。"),
                            Modifier.padding(vertical=8.dp),style=nativeTextStyle(color=muted,fontSize=13.sp,scale=scale))
                        val choices=listOf(HOLIDAY_AUTO to "自動（平日跟隨進度）",HOLIDAY_OFF to "關閉所有節慶動畫")+
                            ConsoleHoliday.entries.map{it.name to it.label}
                        Column(Modifier.weight(1f,fill=false).verticalScroll(rememberScrollState())){
                            choices.forEach { (id,label) ->
                                val selected=id==selectedHoliday
                                BasicText((if(selected)"✓  " else "")+NativeLanguage.text(context,label),
                                    Modifier.fillMaxWidth().clip(RoundedCornerShape(12.dp))
                                        .background(if(selected)blockBg else Color.Transparent)
                                        .clickable { chooseHoliday(id);showHolidays=false }
                                        .heightIn(min=48.dp).padding(12.dp),
                                    style=nativeTextStyle(color=ink,fontSize=16.sp,scale=scale))
                            }
                        }
                    }
                }
                var versionTaps by remember { mutableIntStateOf(0) }
                var pendingTap by remember { mutableStateOf<kotlinx.coroutines.Job?>(null) }
                NativeComponentCard(if(material)"material" else "miuix",card,ink,
                    materialContainer=if(material)colors!!.surfaceBright else Color.Unspecified){
                    Column(Modifier.fillMaxWidth().padding(horizontal=18.dp,vertical=16.dp),verticalArrangement=Arrangement.spacedBy(12.dp)){
                        Row(Modifier.fillMaxWidth(),verticalAlignment=Alignment.CenterVertically,horizontalArrangement=Arrangement.SpaceBetween){
                            BasicText(NativeLanguage.text(context,"執行狀態"),style=nativeTextStyle(color=muted,fontSize=13.sp,fontWeight=FontWeight.Medium,scale=scale),maxLines=1)
                            Box(
                                modifier=Modifier
                                    .clip(RoundedCornerShape(8.dp))
                                    .background(blockBg)
                                    .clickable {
                                        haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                                        pendingTap?.cancel()
                                        versionTaps++
                                        if(versionTaps==6){
                                            versionTaps=0
                                            pendingTap=null
                                            showHolidays=true
                                        }else{
                                            pendingTap=updateScope.launch {
                                                kotlinx.coroutines.delay(500)
                                                val single=versionTaps==1
                                                versionTaps=0
                                                pendingTap=null
                                                if(single) ApkReleaseFeed.checkNowWithToast(context)
                                            }
                                        }
                                    }
                                    .heightIn(min=32.dp)
                                    .padding(horizontal=10.dp,vertical=4.dp),
                                contentAlignment=Alignment.Center
                            ){
                                BasicText(
                                    shortVersion,
                                    style=nativeTextStyle(color=muted,fontSize=12.sp,fontWeight=FontWeight.Medium,scale=scale).copy(fontFamily=FontFamily.Monospace),
                                    maxLines=1
                                )
                            }
                        }
                        uptimeRow?.optString("value")?.takeIf{it.isNotBlank()}?.let{ up ->
                            Column(Modifier.fillMaxWidth(),verticalArrangement=Arrangement.spacedBy(3.dp)){
                                BasicText(NativeLanguage.text(context,"開機時間"),style=nativeTextStyle(color=muted,fontSize=11.sp,fontWeight=FontWeight.Normal,scale=scale))
                                BasicText(NativeLanguage.text(context,up),style=nativeTextStyle(color=ink,fontSize=14.sp,fontWeight=FontWeight.SemiBold,scale=scale).copy(fontFeatureSettings="tnum"))
                            }
                        }
                        sleepRow?.optString("value")?.takeIf{it.isNotBlank()}?.let{ value ->
                            val duration=if(sleepPctLabel==null)value else value.substringBeforeLast("(").trim()
                            Column(Modifier.fillMaxWidth(),verticalArrangement=Arrangement.spacedBy(3.dp)){
                                Row(Modifier.fillMaxWidth(),verticalAlignment=Alignment.CenterVertically){
                                    BasicText(NativeLanguage.text(context,"深度睡眠"),modifier=Modifier.weight(1f),style=nativeTextStyle(color=muted,fontSize=11.sp,fontWeight=FontWeight.Normal,scale=scale))
                                    if(sleepPctLabel!=null)BasicText(sleepPctLabel,style=nativeTextStyle(color=okFg,fontSize=13.sp,fontWeight=FontWeight.SemiBold,scale=scale).copy(fontFeatureSettings="tnum"))
                                }
                                if(duration.isNotBlank()&&duration!=sleepPctLabel)BasicText(NativeLanguage.text(context,duration),style=nativeTextStyle(color=ink,fontSize=14.sp,fontWeight=FontWeight.SemiBold,scale=scale).copy(fontFeatureSettings="tnum"))
                            }
                        }
                        if(sleepPct!=null){
                            Box(Modifier.fillMaxWidth().height(6.dp).clip(RoundedCornerShape(999.dp)).background(ink.copy(alpha=.08f))){
                                if(sleepPct>0f)Box(Modifier.fillMaxWidth(sleepPct.coerceAtLeast(.04f)).fillMaxHeight().clip(RoundedCornerShape(999.dp)).background(sleepGradient))
                            }
                        }
                        if(hasEngineeringDetails){
                            Box(Modifier.fillMaxWidth().height(1.dp).background(dividerColor))
                            Row(Modifier.fillMaxWidth().clip(RoundedCornerShape(10.dp)).clickable{
                                haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                                detailsExpanded=!detailsExpanded
                            }.heightIn(min=44.dp).padding(vertical=6.dp),verticalAlignment=Alignment.CenterVertically,horizontalArrangement=Arrangement.SpaceBetween){
                                BasicText(NativeLanguage.text(context,"系統核心、權限與工具詳情"),style=nativeTextStyle(color=muted,fontSize=13.sp,fontWeight=FontWeight.Medium,scale=scale),maxLines=1)
                                BasicText(NativeLanguage.text(context,if(detailsExpanded)"收合 ▴" else "展開 ▾"),style=nativeTextStyle(color=muted,fontSize=13.sp,fontWeight=FontWeight.Medium,scale=scale),maxLines=1)
                            }
                            if(detailsExpanded){
                                Column(Modifier.padding(top=2.dp),verticalArrangement=Arrangement.spacedBy(8.dp)){
                                    val permSummary=listOfNotNull(
                                        selinuxRow?.optString("value")?.takeIf{it.isNotBlank()}?.let{"SELinux $it"},
                                        userRow?.optString("value")?.takeIf{it.isNotBlank()}?.let{"User $it"},
                                        mountRow?.optString("value")?.split('；',';')?.firstOrNull()?.trim()?.takeIf{it.isNotBlank()}
                                    ).joinToString(" · ")
                                    if(permSummary.isNotEmpty()) DetailKvRow(NativeLanguage.text(context,"權限環境"),NativeLanguage.text(context,permSummary))
                                    managerRow?.optString("value")?.takeIf{it.isNotBlank()}?.let{ v ->
                                        DetailKvRow(managerRow.getString("label"),NativeLanguage.text(context,v.lines().map{it.trim()}.filter{it.isNotEmpty()}.joinToString(" · ")),mono=true)
                                    }
                                    versionRow?.optString("value")?.takeIf{it.isNotBlank()}?.let{ v ->
                                        DetailKvRow(versionRow.getString("label"),v,mono=true)
                                    }
                                    busyboxVerRow?.optString("value")?.takeIf{it.isNotBlank()}?.let{ v ->
                                        DetailKvRow(busyboxVerRow.getString("label"),v,mono=true)
                                    }
                                    runtimeRow?.optString("value")?.takeIf{it.isNotBlank()}?.let{ v ->
                                        DetailKvRow(runtimeRow.getString("label"),v,mono=true)
                                    }
                                    kernelRow?.optString("value")?.takeIf{it.isNotBlank()}?.let{ v ->
                                        DetailCopyBlock(kernelRow.getString("label"),v)
                                    }
                                }
                            }
                        }
                    }
                }
            }

            if(remaining.isNotEmpty()){
                NativeHomeInfoGroup(remaining,card,text,appRootAuthorization=false)
            }
        }
        return
    }

    if(material){
        val colors=androidx.compose.material3.MaterialTheme.colorScheme
        Column(verticalArrangement=Arrangement.spacedBy(2.dp)){
            rows.forEachIndexed { index,row -> key(index,row.getString("label")){
                NativeSettingSegment(index,rows.size){
                CompositionLocalProvider(LocalNativeSettingIcon provides row.optString("iconKey","unknown")){
                    androidx.compose.material3.ListItem(
                        content={androidx.compose.material3.Text(row.getString("label"),style=androidx.compose.material3.MaterialTheme.typography.bodyLarge.copy(fontSize=androidx.compose.material3.MaterialTheme.typography.bodyLarge.fontSize*LocalNativeUiScale.current,lineHeight=androidx.compose.material3.MaterialTheme.typography.bodyLarge.lineHeight*LocalNativeUiScale.current))},
                        supportingContent={androidx.compose.material3.Text(row.getString("value"),style=androidx.compose.material3.MaterialTheme.typography.bodyMedium.copy(fontSize=androidx.compose.material3.MaterialTheme.typography.bodyMedium.fontSize*LocalNativeUiScale.current,lineHeight=androidx.compose.material3.MaterialTheme.typography.bodyMedium.lineHeight*LocalNativeUiScale.current))},
                        leadingContent={NativeSettingIcon()},
                        verticalAlignment=androidx.compose.ui.Alignment.CenterVertically,
                        shapes=androidx.compose.material3.ListItemDefaults.segmentedShapes(index,rows.size),
                        colors=androidx.compose.material3.ListItemDefaults.colors(containerColor=if(LocalNativeSurfaceBacked.current)Color.Transparent else colors.surfaceBright,contentColor=colors.onSurface,supportingContentColor=colors.onSurfaceVariant),
                        modifier=Modifier.fillMaxWidth().then(action(index)?.let { Modifier.clickable(onClick=it) }?:Modifier))
                }
                }
            }}
        }
    }else{
        NativeComponentCard("miuix",card,text){
            NativePreferenceScale {
                rows.forEachIndexed { index,row -> key(index,row.getString("label")){
                    CompositionLocalProvider(LocalNativeSettingIcon provides row.optString("iconKey","unknown")){
                        top.yukonga.miuix.kmp.basic.BasicComponent(title=row.getString("label"),summary=row.getString("value"),
                            startAction={NativeSettingIcon()},insideMargin=PaddingValues(horizontal=16.dp,vertical=16.dp),onClick=action(index))
                    }
                }}
            }
        }
    }
}
