package com.homesnitch.app.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.QrCodeScanner
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.homesnitch.app.data.PairingConfig

@Composable
fun PairingScreen(
    state: AppUiState,
    onScanQrClick: () -> Unit,
    onApplyQrJson: (String) -> Boolean,
    onSaveManual: (PairingConfig) -> Unit,
    onSaveDeviceLabel: (String) -> Unit,
    onReprobeRoute: () -> Unit,
    onUnpair: () -> Unit,
) {
    var qrDraft by remember { mutableStateOf("") }
    var lanUrl by remember(state.pairing.lanUrl) { mutableStateOf(state.pairing.lanUrl) }
    var tailscaleUrl by remember(state.pairing.tailscaleUrl) { mutableStateOf(state.pairing.tailscaleUrl) }
    var baseUrl by remember(state.pairing.baseUrl) { mutableStateOf(state.pairing.baseUrl) }
    var token by remember(state.pairing.token) { mutableStateOf(state.pairing.token) }
    var deviceLabel by remember(state.deviceLabel) { mutableStateOf(state.deviceLabel) }

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .background(HsColors.BgDark),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        item {
            Card(
                colors = CardDefaults.cardColors(containerColor = HsColors.SurfaceDark),
                modifier = Modifier
                    .fillMaxWidth()
                    .border(1.dp, HsColors.BorderDark, RoundedCornerShape(16.dp)),
            ) {
                Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text("Pair with HomeSnitch Daemon", color = HsColors.TextPrimary, fontWeight = FontWeight.Bold, fontSize = 16.sp)
                    Text(
                        "Open Settings → Android Companion Pairing in your HomeSnitch Web UI on Linux or Windows and scan the QR code.",
                        color = HsColors.TextMuted,
                        fontSize = 12.sp,
                    )
                    Button(onClick = onScanQrClick, modifier = Modifier.fillMaxWidth()) {
                        Icon(Icons.Outlined.QrCodeScanner, contentDescription = null)
                        Spacer(Modifier.padding(horizontal = 4.dp))
                        Text("Scan Pairing QR Code")
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedButton(onClick = onReprobeRoute, modifier = Modifier.weight(1f)) {
                            Text("Probe Routes (${state.routeLabel})", fontSize = 12.sp)
                        }
                        if (state.pairing.isConfigured) {
                            OutlinedButton(onClick = onUnpair) {
                                Text("Unpair", color = HsColors.Rose, fontSize = 12.sp)
                            }
                        }
                    }
                }
            }
        }

        item {
            Card(
                colors = CardDefaults.cardColors(containerColor = HsColors.SurfaceDark),
                modifier = Modifier
                    .fillMaxWidth()
                    .border(1.dp, HsColors.BorderDark, RoundedCornerShape(16.dp)),
            ) {
                Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Paste Pairing JSON", color = HsColors.TextPrimary, fontWeight = FontWeight.SemiBold, fontSize = 14.sp)
                    OutlinedTextField(
                        value = qrDraft,
                        onValueChange = { qrDraft = it },
                        placeholder = { Text("{\"lan_url\":\"http://192.168.1.x:8080\",...}", fontSize = 12.sp) },
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedButton(
                        onClick = {
                            if (onApplyQrJson(qrDraft)) qrDraft = ""
                        },
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text("Import JSON Payload")
                    }
                }
            }
        }

        item {
            Card(
                colors = CardDefaults.cardColors(containerColor = HsColors.SurfaceDark),
                modifier = Modifier
                    .fillMaxWidth()
                    .border(1.dp, HsColors.BorderDark, RoundedCornerShape(16.dp)),
            ) {
                Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Manual Endpoint & Token", color = HsColors.TextPrimary, fontWeight = FontWeight.SemiBold, fontSize = 14.sp)
                    OutlinedTextField(
                        value = lanUrl,
                        onValueChange = { lanUrl = it },
                        label = { Text("LAN URL (Wi-Fi)") },
                        placeholder = { Text("http://192.168.1.10:8080") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedTextField(
                        value = tailscaleUrl,
                        onValueChange = { tailscaleUrl = it },
                        label = { Text("Tailscale / Roaming URL") },
                        placeholder = { Text("http://100.x.y.z:8080") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedTextField(
                        value = baseUrl,
                        onValueChange = { baseUrl = it },
                        label = { Text("Fallback Base URL") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedTextField(
                        value = token,
                        onValueChange = { token = it },
                        label = { Text("Bearer Token") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Button(
                        onClick = {
                            onSaveManual(
                                PairingConfig(
                                    baseUrl = baseUrl.trim().ifBlank { lanUrl.trim() },
                                    lanUrl = lanUrl.trim(),
                                    tailscaleUrl = tailscaleUrl.trim(),
                                    token = token.trim(),
                                ),
                            )
                        },
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text("Save Credentials & Connect")
                    }
                }
            }
        }

        item {
            Card(
                colors = CardDefaults.cardColors(containerColor = HsColors.SurfaceDark),
                modifier = Modifier
                    .fillMaxWidth()
                    .border(1.dp, HsColors.BorderDark, RoundedCornerShape(16.dp)),
            ) {
                Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Phone Identity", color = HsColors.TextPrimary, fontWeight = FontWeight.SemiBold, fontSize = 14.sp)
                    OutlinedTextField(
                        value = deviceLabel,
                        onValueChange = { deviceLabel = it },
                        label = { Text("Label reported on roaming sync") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedButton(onClick = { onSaveDeviceLabel(deviceLabel) }, modifier = Modifier.fillMaxWidth()) {
                        Text("Update Phone Label")
                    }
                }
            }
        }
    }
}
