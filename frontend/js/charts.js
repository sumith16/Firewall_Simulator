window.SentinelCharts = (() => {
  const charts = {};
  const colors = {green:"#39d98a", red:"#ff6677", orange:"#ffad5c", blue:"#63a8ff", muted:"#718395", grid:"#24313f"};
  const base = {responsive:true, maintainAspectRatio:false, plugins:{legend:{labels:{color:"#aab8c6",boxWidth:9,font:{size:10}}}}};
  function offlineCanvas(id, type, labels, values, palette) {
    const canvas = document.getElementById(id);
    if (!canvas) return;
    const bounds = canvas.getBoundingClientRect(), ratio = window.devicePixelRatio || 1;
    canvas.width = Math.max(1, bounds.width * ratio); canvas.height = Math.max(1, bounds.height * ratio);
    const ctx = canvas.getContext("2d"), width = bounds.width, height = bounds.height;
    ctx.scale(ratio, ratio); ctx.font = "10px system-ui"; ctx.fillStyle = colors.muted;
    if (type === "doughnut") {
      const total = values.reduce((sum,value)=>sum+value,0), x=width/2, y=height/2-5;
      ctx.lineWidth=17; ctx.beginPath(); ctx.strokeStyle=colors.grid; ctx.arc(x,y,40,0,Math.PI*2); ctx.stroke();
      if (total) {
        const split = -Math.PI/2 + Math.PI*2*values[0]/total;
        ctx.beginPath(); ctx.strokeStyle=palette[0]; ctx.arc(x,y,40,-Math.PI/2,split); ctx.stroke();
        ctx.beginPath(); ctx.strokeStyle=palette[1]; ctx.arc(x,y,40,split,Math.PI*1.5); ctx.stroke();
      }
      ctx.textAlign="center"; ctx.fillStyle="#e8eef5"; ctx.font="600 16px system-ui"; ctx.fillText(String(total),x,y+5);
      ctx.font="10px system-ui"; ctx.fillStyle=palette[0]; ctx.fillText("Allowed "+values[0],x-45,height-3);
      ctx.fillStyle=palette[1]; ctx.fillText("Blocked "+values[1],x+45,height-3);
      return;
    }
    const left=type==="horizontal"?88:28, right=width-8, top=8, bottom=height-24;
    const max=Math.max(1,...values), slot=(bottom-top)/Math.max(1,values.length);
    ctx.strokeStyle=colors.grid; ctx.beginPath(); ctx.moveTo(left,bottom); ctx.lineTo(right,bottom); ctx.stroke();
    if (type==="line") {
      ctx.beginPath(); ctx.strokeStyle=colors.green; ctx.lineWidth=2;
      values.forEach((value,i)=>{const x=left+(right-left)*(values.length<2?.5:i/(values.length-1)),y=bottom-(bottom-top)*value/max;i?ctx.lineTo(x,y):ctx.moveTo(x,y);});
      ctx.stroke(); ctx.textAlign="left"; ctx.fillStyle=colors.muted; ctx.fillText(labels[0]||"",left,bottom+16);
      ctx.textAlign="right"; ctx.fillText(labels[labels.length-1]||"",right,bottom+16); return;
    }
    values.forEach((value,i)=>{
      const color=Array.isArray(palette)?palette[i%palette.length]:palette;
      ctx.fillStyle=color;
      if(type==="horizontal"){
        const y=top+slot*i+slot*.2;ctx.textAlign="right";ctx.fillStyle=colors.muted;ctx.fillText(labels[i]||"",left-6,y+slot*.48);
        ctx.fillStyle=color;ctx.fillRect(left,y,(right-left)*value/max,slot*.58);
      }else{
        const x=left+(right-left)*(i+.2)/Math.max(1,values.length),barWidth=(right-left)*.6/Math.max(1,values.length);
        ctx.fillRect(x,bottom-(bottom-top)*value/max,barWidth,(bottom-top)*value/max);
        ctx.textAlign="center";ctx.fillStyle=colors.muted;ctx.fillText(labels[i]||"",x+barWidth/2,bottom+15);
      }
    });
  }
  function drawOffline(data) {
    offlineCanvas("decision-chart","doughnut",["Allowed","Blocked"],[data.allowed||0,data.blocked||0],[colors.green,colors.red]);
    offlineCanvas("protocol-chart","bar",["TCP","UDP","ICMP"],["TCP","UDP","ICMP"].map(key=>data.protocols[key]||0),[colors.blue,colors.orange,"#9f82ff"]);
    offlineCanvas("timeline-chart","line",data.timeline.map(item=>item.label),data.timeline.map(item=>item.total),colors.green);
    offlineCanvas("blocked-chart","horizontal",data.top_blocked.map(item=>item.source_ip),data.top_blocked.map(item=>item.total),colors.red);
  }
  function draw(canvasId, config) {
    const canvas = document.getElementById(canvasId);
    if (!canvas || !window.Chart) return;
    if (charts[canvasId]) charts[canvasId].destroy();
    charts[canvasId] = new Chart(canvas, {...config, options:{...base, ...(config.options || {})}});
  }
  function refresh(data) {
    if (!window.Chart) { drawOffline(data); return; }
    draw("decision-chart", {type:"doughnut",data:{labels:["Allowed","Blocked"],datasets:[{data:[data.allowed,data.blocked],backgroundColor:[colors.green,colors.red],borderWidth:0,hoverOffset:4}]},options:{cutout:"72%",plugins:{legend:{position:"bottom",labels:{color:"#aab8c6",padding:15,boxWidth:8,font:{size:10}}}}}});
    draw("protocol-chart", {type:"bar",data:{labels:["TCP","UDP","ICMP"],datasets:[{label:"Packets",data:["TCP","UDP","ICMP"].map(p=>data.protocols[p]||0),backgroundColor:[colors.blue,colors.orange,"#9f82ff"],borderRadius:4,maxBarThickness:34}]},options:{scales:{x:{ticks:{color:colors.muted},grid:{display:false}},y:{beginAtZero:true,ticks:{color:colors.muted,precision:0},grid:{color:colors.grid}}},plugins:{legend:{display:false}}}});
    draw("timeline-chart", {type:"line",data:{labels:data.timeline.map(x=>x.label),datasets:[{label:"Packets",data:data.timeline.map(x=>x.total),borderColor:colors.green,backgroundColor:"#39d98a22",fill:true,tension:.36,pointRadius:2,pointBackgroundColor:colors.green}]},options:{scales:{x:{ticks:{color:colors.muted,maxTicksLimit:8},grid:{display:false}},y:{beginAtZero:true,ticks:{color:colors.muted,precision:0},grid:{color:colors.grid}}},plugins:{legend:{display:false}}}});
    draw("blocked-chart", {type:"bar",data:{labels:data.top_blocked.map(x=>x.source_ip),datasets:[{label:"Blocked",data:data.top_blocked.map(x=>x.total),backgroundColor:colors.red,borderRadius:4,maxBarThickness:28}]},options:{indexAxis:"y",scales:{x:{beginAtZero:true,ticks:{color:colors.muted,precision:0},grid:{color:colors.grid}},y:{ticks:{color:colors.muted},grid:{display:false}}},plugins:{legend:{display:false}}}});
  }
  return {refresh};
})();
