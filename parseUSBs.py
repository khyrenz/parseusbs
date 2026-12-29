#!/bin/python

# Registry parser, to extract USB connection artifacts from SYSTEM, SOFTWARE, and NTUSER.dat hives
# Author: Kathryn Hedley, khedley@khyrenz.com
# Copyright 2027 Kathryn Hedley, Khyrenz Ltd

# Uses regipy offline hive parser library from Martin G. Korman: https://github.com/mkorman90/regipy/tree/master/regipy
# Uses python-evtx parser from Willi Ballenthin: https://pypi.org/project/python-evtx/
# Uses LnkParse3 parser from Matus Jasnicky: https://github.com/Matmaus/LnkParse3

# Extracts from the following Registry keys/values:
## SYSTEM\Select\Current -> to get kcurrentcontrolset
## SYSTEM\kcurrentcontrolset\Enum\USB
## SYSTEM\kcurrentcontrolset\Enum\USBSTOR
## SYSTEM\kcurrentcontrolset\Enum\SCSI
## SYSTEM\kcurrentcontrolset\Enum\SWD\WPDBUSENUM
## SYSTEM\MountedDevices
## SOFTWARE\Microsoft\Windows Portable Devices\Devices
## SOFTWARE\Microsoft\Windows Search\VolumeInfoCache
## NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders\Desktop
## NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2

# Parses the following Event Logs:
## Event ID 1006 in Microsoft-Windows-Partition%4Diagnostic.evtx
## Event ID 1001 in Microsoft-Windows-Storsvc%4Diagnostic.evtx (EID 1002 parsing removed as no extra info)
## Event ID 505 in Microsoft-Windows-Storage-Storport%4Operational.evtx
## Event IDs 768, 773, 774, and 778 in Microsoft-Windows-BitLocker%4BitLocker Management.evtx

# Parses LNK files using modification time within a recorded session; the last connection may have no recorded disconnect

# Parses artefacts in both the Windows and Windows.old folders, if present

# Bypasses Windows permission errors on a mounted volume using chmod
## This only works if you're running the Terminal window as Administrator

# CSV option produces two CSV output files - one showing USB info (usb-info.csv) and a timeline of connection and disconnection times (usb-timeline.csv)
## These output files are written to the same folder the script was run from
## Events within 3 seconds of each other are merged 

# Dependencies:
## pip3 install regipy python-evtx LnkParse3

# Limitations:
## Only parses Registry hives & Event Logs; does not parse any other artefacts
## Will only replay Registry transaction logs if they're in the same folder as the provided hive
## Only parses event logs and LNK files if the Volume option is used
## Does not detect or clean dirty event logs

# Importing libraries
import sys, os, stat, ctypes, platform, base64, time, subprocess, uuid, json, tempfile, errno, re
import Evtx.Evtx as evtx
import LnkParse3
from xml.dom import minidom
from datetime import datetime,timedelta,timezone
from regipy.registry import RegistryHive
from regipy.recovery import apply_transaction_logs
from regipy.utils import calculate_xor32_checksum
from regipy.exceptions import RegistryKeyNotFoundException
from binascii import hexlify

#Defining object for a connection
class DeviceConnection:
	# initialising new object to empty values
	def __init__(self):
		self.time = ""
		self.connectionType = ""
		self.volumeLabel = ""
		self.volumeSerial = ""
		self.volumeGUID = ""
		self.filesystem = ""
		self.partStyle = ""
		self.volumeCount = ""
		self.driveLetter = ""
		self.deviceSize = ""
		self.ejected = ""
		self.formatMethod = ""
		self.adapterSerial = ""
		self.notes = []
		self.bitLockerProtectors = []
		self.connectDuration = ""
		self.readBytes = ""
		self.writeBytes = ""
		self.bootDevice = ""
		self.archiveFields = set()

#Defining object for a USB device
class ExternalDevice:
	# initialising new object to empty values
	def __init__(self):
		self.name = ""
		self.iSerialNumber = ""
		self.firstConnected = ""
		self.lastConnected = ""
		self.lastRemoved = ""
		self.connections = []
		self.lastDriveLetter = ""
		self.volumeName = ""
		self.diskId = ""
		self.registryDiskId = ""
		self.eventRegistryId = ""
		self.eventRegistryIdTime = ""
		self.userAccounts = []
		self.altSerials = []
		self.eventAltSerials = set()
		self.registryInstance = ""
		self.containerID = ""
		self.parentPath = ""
		self.archiveRegistryFields = set()

	# method to set connection/disconnection time
	def addConnection(self, khyc):
		self.connections.append(khyc)
		self.connections.sort(key=lambda c: datetime.fromisoformat(c.time).timestamp())
	# method to get other connection timestamps
	def getConnections(self):
		return self.connections
	# method to set last drive letter
	def setLastDriveLetter(self, khydl):
		self.lastDriveLetter = khydl
	# method to set volume name
	def setVolumeName(self, khyvn):
		self.volumeName = khyvn
	# method to set disk ID
	def setDiskId(self, khydi):
		self.diskId = khydi
	# method to get disk ID
	def getDiskId(self):
		return self.diskId
	# Keep a distinct SCSI Partmgr DiskId alongside the event RegistryId for UASP.
	def getOutputDiskId(self):
		registryId = registryDiskGuid(self.registryDiskId)
		eventId = registryDiskGuid(self.eventRegistryId)
		scsiId = registryDiskGuid(self.diskId)
		if scsiId:
			ids = (eventId, registryId, scsiId)
		else:
			ids = (registryId or eventId,)
		return " | ".join(dict.fromkeys(guid for guid in ids if guid))
	# method to add user account
	def addUser(self, khyu):
		self.userAccounts.append(khyu)
	# method to get user accounts
	def getUsers(self):
		return self.userAccounts
	# method to add serial number
	def addAltSerial(self, kser):
		self.altSerials.append(kser)

#Function to display tool, header
def printHeader() -> None:
	print("parseUSBs version 2.3")
	print("Registry parser, to extract USB connection artifacts from registry hives, event logs and LNK files")
	print("Author: Kathryn Hedley, khedley@khyrenz.com")
	print("Copyright 2027 Kathryn Hedley, Khyrenz Ltd")
		
# Function to display help info
def printHelp() -> None:
	print('Usage: python3 parseUSBs.py <options>')
	print('Options:')
	print('	-h 			Print this help message')
	print('	-s <SYSTEM hive>	Parse this SYSTEM hive')
	print('	-u <NTUSER.dat hive> 	Parse this NTUSER.DAT hive. This argument is optional & multiple can be provided.')
	print('				If omitted, connections to user accounts won\'t be made')
	print('	-v <drive letter>	Parse this mounted volume')
	print('				Use either this "-v" option or the individual hive options.')
	print('				Using this option means USB-related Windows Event Logs will also be parsed.')
	print('				If present, Windows.old Registry hives, Event Logs and LNK files will also be parsed.')
	print('				If this option is provided, "-s|-u|-w" options will be ignored')
	print('				*IMPORTANT*: Please make sure you are running this script in a terminal window that is running')
	print('				as Administrator to auto-bypass Windows permission issues')
	print('	-w <SOFTWARE hive>	Parse this SOFTWARE HIVE. This argument is optional.')
	print('				If omitted, some drive letters and volume names may be missing in the output')
	print('	-o <csv|keyval>		Output to either CSV or key-value pair format. Default is key-value pairs')
	print('				Note: outputs two CSV files - usb-info.csv & usb-timeline.csv')
	print('	-d <output dir>		Define output folder if \'-o csv\' is used. Default is in same folder as the script')
	print()
	print('NOTE: using the CSV output option will output more data than the key-value pair output option')
	print()
	print('Example commands:')
	print('	python3 parseUSBs.py -s C:/Windows/System32/config/SYSTEM -w C:/Windows/System32/config/SOFTWARE')
	print('		-u C:/Users/user1/NTUSER.DAT -o csv')
	print('	python3 parseUSBs.py -s SYSTEM -w SOFTWARE -u NTUSER.DAT_user1 -u NTUSER.DAT_user2')
	print('	(In Windows CMD as Administrator:) python3 parseUSBs.py -v F:')
	print('	(On WSL as Administrator:) python3 parseUSBs.py -v /mnt/f')
	print()

# Function to convert Key Last Write timestamp to readable format
# Usage - convertWin64time(kusbstorkey.header.last_modified)
def convertWin64time(khyts: int) -> datetime:
	return (datetime(1601, 1, 1) + timedelta(microseconds=(khyts//10))).replace(tzinfo=timezone.utc).isoformat()

# Function to get timestamp value (if present) as readable timestamp
def getTime(reg: RegistryHive, regkey: str) -> str:
	try:
		khyconn = reg.get_key(regkey).get_value('(default)').isoformat()
	except:
		khyconn = ""
	return khyconn

# Function to output parsed device data as CSV
def outputCSV(dev: list[ExternalDevice], outfile: str) -> None:
	if not dev:
		print("No USB device connections found")
		print()
	else:
		of = open(outfile, "w")
		
		of.write('Value:,DeviceFriendlyName,iSerialNumber(|otherSerialNumbers),DiskID,FirstConnected,LastConnected,LastRemoved,OtherConnections,OtherDisconnections,LastDriveLetter,VolumeName,VolumeSerials,VolumeGUIDs,UserAccounts\n')
		of.write('Source:,USBSTOR-FriendlyName,USBSTOR/EventLogs,SYSTEM-USBSTOR/SCSI-Partmgr/EventLogs-RegistryId,USBSTOR-0065,USBSTOR-0066,USBSTOR-0067,Partition%4Diagnostic.evtx,Partition%4Diagnostic.evtx,SYSTEM-MountedDevices/SOFTWARE-Windows Portable Devices,SOFTWARE-VolumeInfoCache/SOFTWARE-Windows Portable Devices,Partition%4Diagnostic.evtx,Partition%4Diagnostic.evtx,NTUSER-MountPoints2\n')
		
		for khyd in dev:
			uacc=""
			for khyu in khyd.userAccounts:
				if uacc == "":
					uacc = khyu
				else:
					uacc += "|"+khyu
			oconn=""
			for khyocn in khyd.connections:
				if khyocn.connectionType == "Connect":
					if oconn == "":
						oconn = khyocn.time
					else:
						oconn += "|"+khyocn.time
			dconn=""
			for khydcn in khyd.connections:
				if khydcn.connectionType == "Disconnect":
					if dconn == "":
						dconn = khydcn.time
					else:
						dconn += "|"+khydcn.time
			vsns=""
			vguids=""
			for khyvs in khyd.connections:
				if khyvs.volumeSerial != "":
					if vsns == "":
						vsns += khyvs.volumeSerial + " (" + khyvs.partStyle + ";" + khyvs.filesystem + ")"
					else:
						#Code to add all without deduplication - vsns += " | " + khyvs.volumeSerial + " (" + khyvs.partStyle + ";" + khyvs.filesystem + ")"
						#Deduplicating results:
						if khyvs.volumeSerial not in vsns:
							vsns += " | " + khyvs.volumeSerial + " (" + khyvs.partStyle + ";" + khyvs.filesystem + ")"
				if khyvs.volumeGUID != "":
					if vguids == "":
						vguids += khyvs.volumeGUID
					else:
						#Deduplicating results:
						if khyvs.volumeGUID not in vguids:
							vguids += " | " + khyvs.volumeGUID
			dsns=khyd.iSerialNumber
			for khyds in khyd.altSerials:
				if khyds != "":
					dsns += "|"+khyds
					
			of.write(','+str(khyd.name)+','+dsns+','+khyd.getOutputDiskId()+','+khyd.firstConnected+','+khyd.lastConnected+','+khyd.lastRemoved+','+oconn+','+dconn+','+str(khyd.lastDriveLetter)+','+str(khyd.volumeName)+','+vsns+','+vguids+','+uacc+"\n") 
		of.close()

# Function to output parsed device data as Key/Value pairs
def outputKV(dev: list[ExternalDevice]) -> None:
	if not dev:
		print("No USB device connections found")
		print()
	else:
		for khyd in dev:
			print("Device Friendly Name:", str(khyd.name))
			print("iSerialNumber:", str(khyd.iSerialNumber))
			for khysns in khyd.altSerials:
				print("Other Serial Number:", khysns)
			print("DiskID (SCSI):", str(khyd.diskId))
			print("First Connected:", khyd.firstConnected)
			print("Last Connected:", khyd.lastConnected)
			print("Last Removed:", khyd.lastRemoved)
			for khycn in khyd.connections:
				if khycn.connectionType == "Connect":
					print("Other Connection:", khycn.time)
			for khycn in khyd.connections:
				if khycn.connectionType == "Disconnect":
					print("Other Disconnection:", khycn.time)
			print("Last Drive Letter:", str(khyd.lastDriveLetter))
			print("Volume Name:", str(khyd.volumeName))
			for khycn in khyd.connections:
				if khycn.volumeSerial != "":
					print("VSN:", str(khycn.volumeSerial) + " (" + str(khycn.partStyle) + ", " + str(khycn.filesystem) + ")")
				if khycn.volumeGUID != "":
					print("Volume GUID:", str(khycn.volumeGUID))
			for khyu in khyd.userAccounts:
				print("User Account:", khyu)
			print()

# Add notes to events including BitLocker info or the adapter serial from Event 505.
def timelineNotes(con):
	notes = []
	for timestamp, note, ident, volume, protector, userSid in sorted(con.notes, key=lambda item: datetime.fromisoformat(item[0])):
		protectors = [protector] if protector else []
		if not protector:
			for ptime, pident, pvolume, pguid in sorted(con.bitLockerProtectors, key=lambda item: datetime.fromisoformat(item[0])):
				if datetime.fromisoformat(ptime) > datetime.fromisoformat(timestamp):
					continue
				if (ident and pident and ident != pident) or (volume and pvolume and volume != pvolume):
					continue
				if ((ident and ident == pident) or (volume and volume == pvolume)) and pguid not in protectors:
					protectors.append(pguid)
		if protectors:
			note += " - Key ID: " + "; ".join(guid[:8].upper() for guid in protectors)
		if userSid:
			note += ", user: " + userSid
		if note not in notes:
			notes.append(note)
	if con.adapterSerial.strip():
		notes.append("Adapter S/N: " + con.adapterSerial.strip())
	return timelineCsvField(" | ".join(notes))

# Escape commas and quotes in CSV fields populated by BitLocker events.
def timelineCsvField(value):
	return '"' + value.replace('"', '""') + '"' if any(c in value for c in ',"\r\n') else value

# Function to output timeline of connections & disconnections as CSV
def outputTimeline(kdevs: list[ExternalDevice], outf: str) -> None:
	if kdevs:
		of = open(outf, "w")
		
		#Writing out column headers
		of.write('Timestamp,Type,DeviceFriendlyName,iSerialNumber,DiskID,DriveLetter,VolumeName,VolumeSerial,VolumeGUID,PartitionStyle,Filesystem,VolumeCount,FormatMethod,DeviceSize,SafelyEjected,BootDevice,ConnectDuration(secs),ReadBytes,WriteBytes,Notes\n')
		
		#Sort all connection and disconnection events across devices by timestamp & write out to CSV file
		ktimeline = [(kdv, kdc) for kdv in kdevs for kdc in kdv.connections]
		for kdv, kdc in sorted(ktimeline, key=lambda event: datetime.fromisoformat(event[1].time)):
			of.writelines(kdc.time+","+str(kdc.connectionType)+","+str(kdv.name)+","+str(kdv.iSerialNumber)+","+kdv.getOutputDiskId()+","+str(kdc.driveLetter)+","+timelineCsvField(str(kdc.volumeLabel))+","+str(kdc.volumeSerial)+","+str(kdc.volumeGUID)+","+str(kdc.partStyle)+","+str(kdc.filesystem)+","+str(kdc.volumeCount)+","+(kdc.formatMethod)+","+str(kdc.deviceSize)+","+str(kdc.ejected)+","+str(kdc.bootDevice)+","+str(kdc.connectDuration)+","+str(kdc.readBytes)+","+str(kdc.writeBytes)+","+timelineNotes(kdc)+"\n")
		of.close()
	
# Function to check if iSerialNumber in array of ExternalDevice objects
def snInDevArray(ksn: str, kdevarr: list[ExternalDevice]) -> bool:
	for khyd in kdevarr:
		if ksn == khyd.iSerialNumber:
			return True
	return False
	
# Function to check for dirty Registry Hive
def is_dirty(khv: RegistryHive) -> bool:	
	if khv.header.primary_sequence_num != khv.header.secondary_sequence_num:
		print(khv.name.split('\\')[-1] + " is dirty! Sequence numbers don't match; applying transaction logs...")
		return True
		
	chksum = calculate_xor32_checksum(khv._stream.read(508))
	if khv.header.checksum != chksum:
		print(khv.name.split('\\')[-1] + " is dirty! Checksum doesn't match; applying transaction logs...")
		return True
	
	print(khv.name.split('\\')[-1] + " is clean")
	return False

# Function to replay transaction logs
# Uses regipy apply_transaction_logs(hive_path, primary_log_path, secondary_log_path=None, restored_hive_path=None, verbose=False)
def replay_logs(khvpath: str) -> RegistryHive:
	print("Looking for LOG files: "+khvpath+".LOG1 & "+khvpath+".LOG2 in same location as "+khvpath)
	logs = [khvpath+suffix for suffix in (".LOG1", ".LOG2")
			if os.path.isfile(khvpath+suffix) and os.path.getsize(khvpath+suffix) > 0]
	if logs:
		# Keep recovered data off the read-only evidence volume.
		with tempfile.TemporaryDirectory(prefix="parseusbs-") as tmpdir:
			updatedhive = os.path.join(tmpdir, os.path.basename(khvpath))
			updatedhive, dirtypagecount = apply_transaction_logs(
				khvpath, logs[0], logs[1] if len(logs) > 1 else None, updatedhive, False)
			print("Updated hive created: "+updatedhive)
			return RegistryHive(updatedhive)
	else:
		print("Log files not found - dirty hive is being processed")
		return RegistryHive(khvpath)

# Function to change permissions on a folder to allow Registry hives to be accessed
def pychmod(kpath: str, optional=False) -> None:
	try:
		if (not inLinux(kpath)) and os.path.exists(kpath):
			os.chmod(kpath, 0o777)
			print("Permissions modified successfully on path: "+kpath)
		else:
			print("Path not found:", kpath)
	except PermissionError:
		print("Error: Permissions could not be changed on the folder:", kpath)
		print("**Please check you are running your Terminal as an Administrator**")
		print()
		if not optional:
			sys.exit()
	except OSError as e:
		if e.errno != errno.EROFS:
			if not optional:
				raise
			print(f"Error processing permissions on {kpath}: {e}")

# Function to check python is running in an admin terminal
def isAdmin(volp: str) -> bool:
	try:
		if volp.startswith("/"):
			# Cannot determine if running as admin but in Linux, so default to True
			return True
		elif 'wsl' in platform.platform().lower():
			# Cannot determine if running as admin but in WSL, so default to True
			return True
		elif platform.platform().lower().startswith('linux'):
			return os.getuid() == 0
		elif platform.platform().lower().startswith('windows'):
			return ctypes.windll.shell32.IsUserAnAdmin() != 0
	# Default to False
	finally:
		return False

# Function to check python is running in Linux-based terminal
def inLinux(volp: str) -> bool:
	try:
		if 'wsl' in platform.platform().lower():
			return False
		elif 'linux' in platform.platform().lower():
			return True
		elif volp.startswith("/"):
			return True
		elif platform.platform().lower().startswith('linux'):
			return True
		elif platform.platform().lower().startswith('windows'):
			return False
		elif ":" in volp:
			return False
	except Exception:
		#empty value
		pass		
	
	# Default to False
	return False

#Function to check for BitLocker VBR
def isBitLockerVbr(khexvbr: str) -> str:
	#Check VBR signature for BitLocker's '-FVE-FS-'
	fstype=hexToText(khexvbr[6:22])
	if fstype.startswith("-FVE-FS-"):
		return True
	else:
		return False
	
# Function to get filesystem type from hex VBR
def getFSFromVbr(khexvbr: str) -> str:	
	#Get FAT32 filesystem standard filesystem type label
	fstype=hexToText(khexvbr[164:180])
	if fstype.startswith("FAT"):
		return fstype.strip()
		
	#Otherwise, use OEM label if possible
	fstype=hexToText(khexvbr[6:22]).upper()
	if fstype.startswith("EXFAT"):
		return "exFAT"
	elif fstype.startswith("NTFS"):
		return "NTFS"
	
	#Otherwise, where BitLocker is in use, use offsets with known values for set FS types as OEM label overwritten
	if isBitLockerVbr(khexvbr):
		khxval1=khexvbr[22:30]
		khxval2=khexvbr[32:34]
		if khxval1 == "00000000" and khxval2 == "00" :
			return "exFAT"
		elif khxval1 != "00000000" and khxval2 == "00" :
			return "NTFS"
	
	return ""

# Function to get VSN from VBR depending on filesystem type offset
def getVsnFromVbr(khexvbr: str) -> str:
	kfstype=getFSFromVbr(khexvbr)
	vbrvsnoffset=0
	vbrvsnsize=4
	#Getting VSN offset & size (where not 4)
	if kfstype.startswith("exFAT"):
		vbrvsnoffset=100
	elif kfstype.startswith("NTFS"):
		vbrvsnoffset=72
		vbrvsnsize=8
	elif kfstype.startswith("FAT"):
		vbrvsnoffset=67
	
	if vbrvsnoffset > 0:
		khyvsn=khexvbr[(vbrvsnoffset*2):((vbrvsnoffset+vbrvsnsize)*2)]
		return(flipEndianness(khyvsn)) #+" (" +kfstype+")")
	else:
		return ""

#Function to convert hex to guid
def getGuidFromVbr(khexvbr: str) -> str:
	khexguid=khexvbr[320:352]
	return str(uuid.UUID(bytes_le=bytes.fromhex(khexguid))).upper()

# Function to use OEM name from hex VBR to try & determine how the volume was formatted, if possible
def getOEMFromVbr(kyhexvbr: str) -> str:
	khyoem=hexToText(kyhexvbr[6:22]).upper()
	if khyoem.startswith("MSDOS") or khyoem.startswith("MSWIN"):
		return "MS Windows format"
	if khyoem.startswith("NTFS"):
		return "MS Windows Disk Management"
	if khyoem.startswith("MTOOL"):
		return "Linux mtool mformat"
	if khyoem.startswith("MKDOSFS"):
		return "Linux mtool mformat"
	if khyoem.startswith("BSD"):
		return "macOS Disk Utility / BSD"
	# Unknown - return empty string
	return ""
	
# Function to change endianness of a hex string
def flipEndianness(khexstr: str) -> str:
	outstr=""
	try:
		for i in range(len(khexstr),0,-2):
			outstr=outstr+khexstr[i-2:i]
	finally:
		return outstr

# Function to convert hex string to ascii text
def hexToText(khyhexstr: str) -> str:
	outstr=""
	for i in range(0,len(khyhexstr),2):
		outstr=outstr+chr(int(khyhexstr[i : i + 2], 16))
	return outstr

# Function to strip out prepended data from S/N if UASP device
def stripUaspMarker(ksn: str) -> str:
	umarker="MSFT30"
	if ksn.startswith(umarker):
		return ksn[len(umarker):]
	else:
		return ksn
	
# Check if two (str) dates are within 'secdiff' seconds of each other (either way)
def timesInRange(ktm1: str, ktm2: str, secdiff: int) -> bool:
	if ktm1 == "" or ktm2 == "" or secdiff < 1:
		return False
	ktm1Secs = datetime.fromisoformat(ktm1).timestamp()
	ktm2Secs = datetime.fromisoformat(ktm2).timestamp()

	if ktm1Secs <= (ktm2Secs + secdiff) and ktm1Secs >= (ktm2Secs - secdiff):
		return True
	else:
		return False

# Check if str date ktm1 is before date ktm2, but within secdiff seconds
def timeIsBefore(ktm1: str, ktm2: str, secdiff: int) -> bool:
	if ktm1 == "" or ktm2 == "" or secdiff < 1:
		return False
	ktm1Secs = datetime.fromisoformat(ktm1).timestamp()
	ktm2Secs = datetime.fromisoformat(ktm2).timestamp()

	if ktm1Secs <= (ktm2Secs) and ktm1Secs >= (ktm2Secs - secdiff):
		return True
	else:
		return False
		
# Get difference bwetween two dates, assuming ktm should be AFTER basetm
def datetimeDiff(basetm: str, ktm: str) -> float:
	ktmSecs = datetime.fromisoformat(ktm).timestamp()
	kbasetmSecs = datetime.fromisoformat(basetm).timestamp()
	return round(ktmSecs,15) - round(kbasetmSecs,15)

# Remove all characters after the last '&' character in a string, including the '&' itself
def removeAmpEnd(kystr1: str) -> str:
	amp = kystr1.find('&', 2)
	remove = len(kystr1)-amp
	
	if amp > 0:
		return kystr1[:-remove]
	else:
		return kystr1
		
# Convert string timestamp to datetime value
def convertTimestamp(khyts: str) -> datetime:
	try:
		return datetime.strptime(khyts,'%Y-%m-%d %H:%M:%S.%f%z').astimezone(timezone.utc).isoformat()
	except ValueError:
		#No timezone in string
		return datetime.strptime(khyts,'%Y-%m-%d %H:%M:%S.%f').replace(tzinfo=timezone.utc).isoformat()
	return ""   

# Normalise a Registry DiskId or event RegistryId, never treating the zero GUID as identity.
def registryDiskGuid(value):
	try:
		guid = uuid.UUID(str(value or "").strip())
		return str(guid) if guid.int else ""
	except (ValueError, AttributeError, TypeError):
		return ""

# Keep this separate from the Registry-sourced ID used for identity matching.
def rememberEventRegistryId(d, registryId, timestamp):
	guid = registryDiskGuid(registryId)
	if guid and (not d.eventRegistryIdTime or datetime.fromisoformat(timestamp) > datetime.fromisoformat(d.eventRegistryIdTime)):
		d.eventRegistryId = "{" + guid + "}"
		d.eventRegistryIdTime = timestamp

def eventSerial(value):
	return stripUaspMarker(str(value or "").strip()).casefold()

# Match event RegistryId to Partmgr DiskId first, then USB iSerialNumber, and only then an alternative serial unique across devices
def matchEventDevice(devices, SYSTEM, controlset, parent, sn, registryId="", sharedAltSerials=(), allowAlt=True):
	def norm(v):
		return str(v or "").strip().casefold()
	def matchesInstance(instance, prefix):
		return bool(prefix) and (instance == prefix or instance.startswith(prefix+"&"))

	guid = registryDiskGuid(registryId)
	regMatches = [d for d in devices if guid and guid == registryDiskGuid(d.registryDiskId or d.diskId)]
	if len(regMatches) == 1:
		return regMatches[0]
	candidates = regMatches or devices

	parent_sn = eventSerial(parent.rsplit("\\", 1)[-1]) if parent else ""
	serial = eventSerial(sn)
	primary = [d for d in candidates if parent_sn and parent_sn == eventSerial(d.iSerialNumber)]
	if len(primary) == 1:
		return primary[0]

	mapped = []
	prefix = container = ""
	if parent and parent.lower().startswith("usb\\"):
		if SYSTEM is not None:
			try:
				key = SYSTEM.get_key("SYSTEM\\"+controlset+"\\Enum\\"+parent)
				prefix = norm(key.get_value("ParentIdPrefix"))
				container = norm(key.get_value("ContainerID"))
			except RegistryKeyNotFoundException:
				pass
		for d in primary or candidates:
			instance = norm(d.registryInstance)
			if norm(d.parentPath) == norm(parent) or matchesInstance(instance, prefix) or matchesInstance(instance, parent_sn):
				if container and norm(d.containerID) and norm(d.containerID) != container:
					continue
				mapped.append(d)
	if len(mapped) == 1:
		return mapped[0]

	primary = mapped or primary
	if not primary:
		primary = [d for d in candidates if serial and serial == eventSerial(d.iSerialNumber)]
		if len(primary) == 1:
			return primary[0]

	# Do not treat an alternative serial as "unique" just because another device has not yet appeared in the chronological processing pass
	if not allowAlt or not serial or serial in sharedAltSerials:
		return None
	alternates = [d for d in devices if serial in d.eventAltSerials or
		any(serial == eventSerial(alias) for alias in d.altSerials)]
	if len(alternates) == 1 and alternates[0] in candidates and (not primary or alternates[0] in primary):
		return alternates[0]
	return None

# Establish aliases and identify shared serials before assigning any event data.
# Include unknown USB parents in the collision check; they may not have a Registry device.
def scanEventAliases(kmtvol, devices, SYSTEM, controlset, aliasParents):
	if not kmtvol:
		return True
	logs = (("Microsoft-Windows-Partition%4Diagnostic.evtx", "1006"),
		("Microsoft-Windows-Storsvc%4Diagnostic.evtx", "1001"))
	complete = True
	for filename, wanted in logs:
		path = kmtvol + "Windows/System32/winevt/Logs/" + filename
		if not os.path.exists(path):
			continue
		try:
			with evtx.Evtx(path) as log:
				for record in log.records():
					root = minidom.parseString(record.xml())
					eid = root.getElementsByTagName("System")[0].getElementsByTagName("EventID")[0].firstChild.nodeValue
					if eid != wanted:
						continue
					data = {element.getAttribute("Name"): element.firstChild.nodeValue
						for element in root.getElementsByTagName("Data")
						if element.firstChild is not None and element.getAttribute("Name") in ("ParentId", "SerialNumber", "RegistryId")}
					parent = data.get("ParentId", "")
					serial = eventSerial(data.get("SerialNumber", ""))
					if not serial or not parent.lower().startswith("usb\\"):
						continue
					aliasParents.setdefault(serial, set()).add(parent.strip().casefold())
					d = matchEventDevice(devices, SYSTEM, controlset, parent, data.get("SerialNumber", ""),
						data.get("RegistryId", ""), allowAlt=False)
					if d is not None and serial != eventSerial(d.iSerialNumber):
						d.eventAltSerials.add(serial)
		except Exception:
			complete = False
	return complete

# Identify the connection active at the specified timestamp (if recorded).
def connectionAt(d, timestamp):
	if not timestamp:
		return None
	for con in reversed(d.getConnections()):
		if not con.time or datetimeDiff(con.time, timestamp) < 0:
			continue
		ctype = con.connectionType.lower()
		if "disconnect" in ctype:
			return None
		if "connect" in ctype:
			return con
	return None

# Find the recorded last connection, but never use last-known registry data on an earlier session.
def lastRegistryConnection(d):
	for con in reversed(d.getConnections()):
		ctype = con.connectionType.lower()
		if "disconnect" in ctype:
			continue
		if "connect" in ctype:
			return con if con.connectionType in ("Last Connect", "First and Last Connect") else None
	return None

# Earlier sessions require a disconnect; the final recorded connection may remain open.
def lnkConnectionAt(d, timestamp):
	if not timestamp:
		return None
	ktm = datetime.fromisoformat(timestamp)
	start = None
	for con in d.getConnections():
		if not con.time:
			continue
		ctype = con.connectionType.lower()
		if "disconnect" in ctype:
			if start is not None and datetime.fromisoformat(start.time) < ktm < datetime.fromisoformat(con.time):
				return start
			start = None
		elif "connect" in ctype:
			start = con
	# Only the final connection can remain open without a recorded disconnect.
	if start is not None and datetime.fromisoformat(start.time) < ktm:
		return start
	return None

# Find the closest connection/disconnection of the same type within two seconds.
def closestEvent(d, timestamp, disconnect=False):
	matches = []
	for c in d.getConnections():
		ctype = c.connectionType.lower()
		if ("disconnect" in ctype) != disconnect or "connect" not in ctype:
			continue
		if not timesInRange(c.time, timestamp, 3):
			continue
		a, b = sorted((datetime.fromisoformat(c.time), datetime.fromisoformat(timestamp)))
		if any(other.time and a < datetime.fromisoformat(other.time) < b and
				("disconnect" in other.connectionType.lower()) != disconnect
				for other in d.getConnections()):
			continue
		matches.append(c)
	return min(matches, key=lambda c: abs(datetimeDiff(c.time, timestamp))) if matches else None

# LNK VolumeID stores a 32-bit serial; retain an existing full NTFS VBR serial.
def lnkSerialMatches(con, serial):
	vsn = con.volumeSerial.casefold()
	serial = serial.casefold()
	return bool(serial) and (vsn == serial or
		(len(vsn) == 16 and "ntfs" in con.filesystem.lower() and vsn[-8:] == serial))

# Find the hives and user profiles belonging to one Windows installation.
def findInstallationHives(kmtvol, archived=False):
	userfolders=[]
	sysconfdir=kmtvol+"Windows/System32/config"
	
	#Changing Windows permissions to allow access to each system hive
	if not archived or os.path.isdir(sysconfdir):
		pychmod(sysconfdir, optional=archived)
	
	sysHive=sysconfdir+"/SYSTEM"
	swHive=sysconfdir+"/SOFTWARE"
	userHives=[]
	
	if os.path.exists(kmtvol+"Users"):
		try:
			userfolders = []
			with os.scandir(kmtvol+"Users") as entries:
				for f in entries:
					try:
						if f.is_dir(follow_symlinks=False) and f.name.lower() not in ("all users", "default user"):
							userfolders.append(f.path)
					except OSError:
						pass
		except OSError:
			userfolders = []

		for usrdir in userfolders:
			#Changing Windows permissions to allow access to each NTUSER hive
			pychmod(usrdir, optional=archived)
			#Store paths to NTUSER hives
			userHives.append(usrdir+"/NTUSER.DAT")

	return sysHive, swHive, userHives, userfolders

# Open an individual hive, replaying its own transaction logs when needed.
def readInstallationHive(path, optional=False):
	try:
		hive = RegistryHive(path)
		if is_dirty(hive):
			hive = replay_logs(path)
		return hive
	except Exception as e:
		if not optional:
			raise
		print(f"Error processing {path}: {e}")
		return None

# Parse the Registry hives of one installation using that installation's own control set.
def readInstallationRegistry(sysHive, swHive, userHives, allowMissingSystem=False):
	# Checking hives exist & opening to extract keys & values
	SYSTEM = None
	SOFTWARE = None
	swflag=False
	ntuflag=False
	if os.path.isfile(sysHive):
		SYSTEM = readInstallationHive(sysHive, allowMissingSystem)
	elif not allowMissingSystem:
		print("SYSTEM Hive '"+sysHive+" ' does not exist")
		print()
		printHelp()
		sys.exit()
	if os.path.isfile(swHive):
		SOFTWARE = readInstallationHive(swHive, allowMissingSystem)
		swflag = SOFTWARE is not None
	else:
		print("SOFTWARE Hive not being parsed")
	NTUSER=[]
	if not userHives:
		print("User hives not being parsed")
	for kuh in userHives:
		if os.path.isfile(kuh) and not "Default" in kuh:
			nthv = readInstallationHive(kuh, allowMissingSystem)
			if nthv is not None:
				NTUSER.append(nthv)
				ntuflag=True

	# Initialising empty array to store device values & removing empty value that's added
	devices = []
	if SYSTEM is None:
		return devices, SYSTEM, SOFTWARE, ""

	# Getting currentcontrolset value
	currentVal = SYSTEM.get_key('SYSTEM\\Select').get_value('Current')
	khycurrentcontrolset = f"ControlSet{int(currentVal):03d}"
	print("currentcontrolset identified as " + khycurrentcontrolset)

	# Iterating over SYSTEM\currentcontrolset\Enum\USBSTOR key...
	usbstorkhypath = "SYSTEM\\" + khycurrentcontrolset + "\\Enum\\USBSTOR"
	try:
		usbstorkhy = SYSTEM.get_key(usbstorkhypath)
		for kusbstorkey in usbstorkhy.iter_subkeys():
			for kusbstorsnkey in SYSTEM.get_key(usbstorkhypath + "\\" + kusbstorkey.name).iter_subkeys():	
				newDev=ExternalDevice()
				#Get device friendly name
				newDev.name = kusbstorsnkey.get_value('FriendlyName')
				
				#Get device serial number, removing all after the last '&' character, including the '&' itself
				newDev.registryInstance = kusbstorsnkey.name
				newDev.containerID = str(kusbstorsnkey.get_value('ContainerID') or "")
				newDev.iSerialNumber = removeAmpEnd(kusbstorsnkey.name)
				try:
					newDev.registryDiskId = SYSTEM.get_key(usbstorkhypath + "\\" + kusbstorkey.name + "\\" +
						kusbstorsnkey.name + "\\Device Parameters\\Partmgr").get_value("DiskId") or ""
				except RegistryKeyNotFoundException:
					pass
				
				#Get device timestamps (if present)
				newDev.firstConnected = getTime(SYSTEM, "SYSTEM\\" + khycurrentcontrolset + "\\Enum\\USBSTOR\\" + kusbstorkey.name + "\\" + kusbstorsnkey.name + "\\Properties\\{83da6326-97a6-4088-9453-a1923f573b29}\\0065")
				newDev.lastConnected = getTime(SYSTEM, "SYSTEM\\" + khycurrentcontrolset + "\\Enum\\USBSTOR\\" + kusbstorkey.name + "\\" + kusbstorsnkey.name + "\\Properties\\{83da6326-97a6-4088-9453-a1923f573b29}\\0066")
				newDev.lastRemoved = getTime(SYSTEM, "SYSTEM\\" + khycurrentcontrolset + "\\Enum\\USBSTOR\\" + kusbstorkey.name + "\\" + kusbstorsnkey.name + "\\Properties\\{83da6326-97a6-4088-9453-a1923f573b29}\\0067")

				#Adding connection events to device
				#Checking if first & last connect events within 2 secs of each other, so only connect event
				if newDev.firstConnected and newDev.lastConnected and (timesInRange(newDev.firstConnected, newDev.lastConnected, 3)):
					dco = DeviceConnection()
					dco.time = newDev.firstConnected
					dco.connectionType = "First and Last Connect"
					newDev.addConnection(dco)
				else:
					if newDev.firstConnected:
						dc1 = DeviceConnection()
						dc1.time = newDev.firstConnected
						dc1.connectionType = "First Connect"
						newDev.addConnection(dc1)
					if newDev.lastConnected:
						dc2 = DeviceConnection()
						dc2.time = newDev.lastConnected
						dc2.connectionType = "Last Connect"
						newDev.addConnection(dc2)
				if newDev.lastRemoved:
					dc3 = DeviceConnection()
					dc3.time = newDev.lastRemoved
					dc3.connectionType = "Last Disconnect"
					newDev.addConnection(dc3)

				#Adding device to array if serial number not blank
				if newDev.iSerialNumber:
					devices.append(newDev)
	except RegistryKeyNotFoundException:
		print(f"Key not found: {usbstorkhypath} - parsing skipped")
			
	# Iterating over SYSTEM\currentcontrolset\Enum\USB key looking for SCSI devices...
	usbkhypath = "SYSTEM\\" + khycurrentcontrolset + "\\Enum\\USB"
	uaspkhypath = "SYSTEM\\" + khycurrentcontrolset + "\\Enum\\SCSI"
	try:
		usbkhy = SYSTEM.get_key(usbkhypath)
		for kusbkey in usbkhy.iter_subkeys():
			for kusbsubkey in SYSTEM.get_key("SYSTEM\\" + khycurrentcontrolset + "\\Enum\\USB\\" + kusbkey.name).iter_subkeys():
				if kusbsubkey.name.startswith('MSFT30'):
					#SCSI device!
					khyzDev=ExternalDevice()
					#Set iSerialNumber
					khyzDev.iSerialNumber = kusbsubkey.name[6:]
					
					#Get ParentIdPrefix to map to SCSI key
					kdevParentId = kusbsubkey.get_value('ParentIdPrefix')
					
					# Iterating over SYSTEM\currentcontrolset\Enum\SCSI key...
					try:
						uaspkhy = SYSTEM.get_key(uaspkhypath)
						for kscsikey in uaspkhy.iter_subkeys():
							for kscsisubkey in SYSTEM.get_key("SYSTEM\\" + khycurrentcontrolset + "\\Enum\\SCSI\\" + kscsikey.name).iter_subkeys():
								#Only adding if has Parent ID - e.g. vmware devices can be added here without a Parent ID - can't link to SCSI key
								if kdevParentId is not None and kscsisubkey.name.startswith(kdevParentId):
									#Get device friendly name
									khyzDev.name = kscsisubkey.get_value('FriendlyName')
									
									#Get Disk ID to map to Volume name
									khyzDev.setDiskId(SYSTEM.get_key("SYSTEM\\" + khycurrentcontrolset + "\\Enum\\SCSI\\" + kscsikey.name + "\\" + kscsisubkey.name + "\\Device Parameters\\Partmgr").get_value('DiskId'))
									
									khyzDev.registryDiskId = khyzDev.diskId or ""
									khyzDev.registryInstance = kscsisubkey.name
									khyzDev.containerID = str(kscsisubkey.get_value('ContainerID') or "")
									khyzDev.parentPath = "USB\\"+kusbkey.name+"\\"+kusbsubkey.name
									#Get device timestamps (if present)
									khyzDev.firstConnected = getTime(SYSTEM, "SYSTEM\\" + khycurrentcontrolset + "\\Enum\\SCSI\\" + kscsikey.name + "\\" + kscsisubkey.name + "\\Properties\\{83da6326-97a6-4088-9453-a1923f573b29}\\0065")
									khyzDev.lastConnected = getTime(SYSTEM, "SYSTEM\\" + khycurrentcontrolset + "\\Enum\\SCSI\\" + kscsikey.name + "\\" + kscsisubkey.name + "\\Properties\\{83da6326-97a6-4088-9453-a1923f573b29}\\0066")
									khyzDev.lastRemoved = getTime(SYSTEM, "SYSTEM\\" + khycurrentcontrolset + "\\Enum\\SCSI\\" + kscsikey.name + "\\" + kscsisubkey.name + "\\Properties\\{83da6326-97a6-4088-9453-a1923f573b29}\\0067")

									#Adding connection events to device
									#Checking if first & last connect events within 3 secs of each other, so only connect event
									if khyzDev.firstConnected and khyzDev.lastConnected and (timesInRange(khyzDev.firstConnected, khyzDev.lastConnected, 3)):
										dco = DeviceConnection()
										dco.time = khyzDev.firstConnected
										dco.connectionType = "First and Last Connect"
										khyzDev.addConnection(dco)
									else:
										if khyzDev.firstConnected:
											dc1 = DeviceConnection()
											dc1.time = khyzDev.firstConnected
											dc1.connectionType = "First Connect"
											khyzDev.addConnection(dc1)
										if khyzDev.lastConnected:
											dc2 = DeviceConnection()
											dc2.time = khyzDev.lastConnected
											dc2.connectionType = "Last Connect"
											khyzDev.addConnection(dc2)
									if khyzDev.lastRemoved:
										dc3 = DeviceConnection()
										dc3.time = khyzDev.lastRemoved
										dc3.connectionType = "Last Disconnect"
										khyzDev.addConnection(dc3)

						#Adding device to array if serial number is not blank & not already in array
						if khyzDev.iSerialNumber and not snInDevArray(khyzDev.iSerialNumber, devices):
							devices.append(khyzDev)
					except RegistryKeyNotFoundException:
						print(f"Key not found: {uaspkhypath} - parsing skipped")		
	except RegistryKeyNotFoundException:
		print(f"Key not found: {usbkhypath} - parsing skipped")
		
	# Iterating over SYSTEM\MountedDevices key to determine last mounted drive letters
	mdlkhypath = "SYSTEM\\MountedDevices"
	try:
		mdlkhy = SYSTEM.get_key(mdlkhypath)
		if mdlkhy:
			for kmdval in mdlkhy.get_values():
				if kmdval.name and kmdval.name.startswith('\\DosDevices\\'):	
					try:
						if kmdval.value is not None:
							khexmd=hexlify(kmdval.value).decode('ascii')
							
							for d in devices:
								khexsn=d.iSerialNumber.encode('utf-16le').hex()
								
								if khexsn in khexmd: 
									#Last drive letter found - add to devices info
									dl = kmdval.name[-2:] + '\\'
									d.setLastDriveLetter(dl)
									
					except Exception as e:
						print(f"Error processing DosDevices values in MountedDevices: {e}")
						continue
				
				#Extracting volume GUID values to add to output and to search NTUSER hive
				if kmdval.name and kmdval.name.startswith('\\??\\Volume{'):
					volguid=kmdval.name[-37:]
					volguid=volguid[:-1]
					
					try:
						if kmdval.value is not None:
							khexmd=hexlify(kmdval.value).decode('ascii')

							for d in devices:
								khexsn=d.iSerialNumber.encode('utf-16le').hex()
								
								if khexsn in khexmd: 
									#Volume GUID found
									#Looking for last connect event from registry to add volume GUID to (if not there already)
									for cn in d.getConnections():
										if "connect" in cn.connectionType.lower() and "last" in cn.connectionType.lower() and cn.volumeGUID == "":
											cn.volumeGUID = volguid + " (Win)"
											break
									
									#Iterating NTUSER.DAT hives, only if NTUSER.dat hive provided & valid
									if ntuflag:
										for NTU in NTUSER:
											#Getting user account name from NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders\Desktop
											kusername=NTU.get_key('NTUSER.DAT\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Shell Folders').get_value('Desktop')
											
											#Output is of format C:\Users\<user>\Desktop -> extracting username
											kusername=kusername.split('\\')[2]
											
											#Checking NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2 for disk GUID
											for khymp in NTU.get_key('NTUSER.DAT\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\MountPoints2').iter_subkeys():
												if volguid in khymp.name:
													d.addUser(kusername)
													break
					except:
						#empty value
						continue
	except RegistryKeyNotFoundException:
		print(f"Key not found: {mdlkhypath} - parsing skipped")
		
	if swflag:
		# Iterating over SOFTWARE\Microsoft\Windows Portable Devices\Devices to determine volume name or last drive letter...
		wpdkhypath = "SOFTWARE\\Microsoft\\Windows Portable Devices\\Devices"
		try:
			wpdkhy = SOFTWARE.get_key(wpdkhypath)
			for kwpdkey in wpdkhy.iter_subkeys():
				for kdev in devices:
					if kdev.iSerialNumber.lower() in kwpdkey.name.lower(): 
						#Match to USB device in array
						volName = kwpdkey.get_value('FriendlyName') or ""
						if ":\\" in volName:
							#Drive letter, not volume name - add to devices info if not already added
							if kdev.lastDriveLetter == "":
								kdev.setLastDriveLetter(volName)
						else: #Volume name
							kdev.setVolumeName(volName)

					elif kdev.getDiskId().lower() and kdev.getDiskId().lower() in kwpdkey.name.lower():
						#Match to USB device on Disk ID (SCSI)
						volName = kwpdkey.get_value('FriendlyName') or ""
						if ":\\" in volName:
							#Drive letter, not volume name - add to devices info if not already added
							if kdev.lastDriveLetter == "":
								kdev.setLastDriveLetter(volName)
						else: #Volume name
							kdev.setVolumeName(volName)
		except RegistryKeyNotFoundException:
			print(f"Key not found: {wpdkhypath} - parsing skipped")
	 
	# Iterating over SYSTEM\CurrentControlSet\Enum\SWD\WPDBUSENUM to determine volume name or last drive letter...
	swdkhypath = "SYSTEM\\" + khycurrentcontrolset + "\\Enum\\SWD\\WPDBUSENUM"
	try:
		swdkhy = SYSTEM.get_key(swdkhypath)
		for kkwpdkey in swdkhy.iter_subkeys():
			#Checking if key name contains iSerialNumber (>1 hash symbol) or DiskID (1 hash symbol)
			ksnum = ""
			kdid = ""
			if kkwpdkey.name.count('#') > 1:
				ksnum = removeAmpEnd(kkwpdkey.name.split('#')[2])
			else:
				kdid = kkwpdkey.name.split('#')[0]
			
			for kdev in devices:
				if ksnum != "" and kdev.iSerialNumber.lower() in ksnum.lower(): 
					#Match to USB device in array - get data in FriendlyName value
					volName = kkwpdkey.get_value('FriendlyName') or ""
					if ":\\" in volName:
						#Drive letter, not volume name - add to devices info if not already added
						if kdev.lastDriveLetter == "":
							kdev.setLastDriveLetter(volName)
					else: #Volume name
						if kdev.volumeName == "":
							kdev.setVolumeName(volName)
				elif kdid != "" and kdev.getDiskId().lower() and kdev.getDiskId().lower() in kdid.lower():
					#Match to USB device on Disk ID (SCSI)
					volName = kkwpdkey.get_value('FriendlyName') or ""
					if ":\\" in volName:
						#Drive letter, not volume name - add to devices info if not already added
						if kdev.lastDriveLetter == "":
							kdev.setLastDriveLetter(volName)
					else: #Volume name
						if kdev.volumeName == "":
							kdev.setVolumeName(volName)
	except RegistryKeyNotFoundException:
		print(f"Key not found: {swdkhypath} - parsing skipped")

	#if volume option is provided, find & parse event logs for connection & disconnection events
	return devices, SYSTEM, SOFTWARE, khycurrentcontrolset

# Parse event logs and the VolumeInfoCache for one installation.
def parseInstallationLogs(kmtvol, devices, SYSTEM, SOFTWARE, khycurrentcontrolset, optional=False, sharedAltSerials=None):
	swflag = SOFTWARE is not None
	#Event logs to parse to get USB connections
	partDiagEvtx=kmtvol+"Windows/System32/winevt/Logs/Microsoft-Windows-Partition%4Diagnostic.evtx"
	partDiagEvtId='1006'
	storsvcEvtx=kmtvol+"Windows/System32/winevt/Logs/Microsoft-Windows-Storsvc%4Diagnostic.evtx"
	storsvcEvtId='1001'
	storportEvtx=kmtvol+"Windows/System32/winevt/Logs/Microsoft-Windows-Storage-Storport%4Operational.evtx"
	storportEvtId='505'


	if kmtvol:
		try:
			if os.path.exists(partDiagEvtx):
				print("Opening: ", partDiagEvtx)
				with evtx.Evtx(partDiagEvtx) as evtxlog:
					for evtxrecord in evtxlog.records():
						#print(evtxrecord.xml())
						root = minidom.parseString(evtxrecord.xml())
						eId=""
						eTime=""
						parent=""
						parent_sn=""
						sn=""
						registryId=""
						make=""
						model=""
						vsn=""
						vfs=""
						volguid=""
						vfm=""
						partStyle=""
						safeEject=""
						connect=False
						disconnect=False
						exists=False

						#Getting Event ID & time	
						sysinfo = root.getElementsByTagName('System')[0]
						eId = sysinfo.getElementsByTagName('EventID')[0].firstChild.nodeValue
					
						if eId == partDiagEvtId:
							eTime = sysinfo.getElementsByTagName('TimeCreated')[0].attributes['SystemTime'].value
						
							elements = root.getElementsByTagName('Data')
							for element in elements:
								if element.attributes['Name'].value == "ParentId":
									try:
										parent = element.firstChild.nodeValue
										#get Serial number in ParentId - everything after last '\'
										parent_sn = stripUaspMarker(element.firstChild.nodeValue[element.firstChild.nodeValue.rindex('\\')+1:])
									except:
										pass
								if element.attributes['Name'].value == "RegistryId":
									try:
										registryId = element.firstChild.nodeValue
									except:
										pass
								if element.attributes['Name'].value == "SerialNumber":
									try:
										sn = stripUaspMarker(element.firstChild.nodeValue)
									except:
										pass
								if element.attributes['Name'].value == "Manufacturer":
									try:
										make = element.firstChild.nodeValue
									except:
										pass
								if element.attributes['Name'].value == "Model":
									try:
										model = element.firstChild.nodeValue
									except:
										pass
								if element.attributes['Name'].value == "PartitionStyle":
									try:
										partStyle = element.firstChild.nodeValue
									except:
										pass
								if element.attributes['Name'].value == "UserRemovalPolicy":
									try:
										safeEject = element.firstChild.nodeValue
									except:
										pass
								if element.attributes['Name'].value == "Vbr0":
									try:
										hexvbr = base64.b64decode(element.firstChild.nodeValue).hex()
										vfs=getFSFromVbr(hexvbr)
										vsn=getVsnFromVbr(hexvbr)
										vfm=getOEMFromVbr(hexvbr)
										volguid=""

										if isBitLockerVbr(hexvbr):
											vfs = vfs + " (BitLocker)"
											volguid=getGuidFromVbr(hexvbr)
										
										#Only USB connection EID 1006 events log the VBR, not disconnection events
										connect=True
									except:
										#No VBR in event entry, so this is a disconnection event
										disconnect=True
										pass
							if parent.startswith("USB\\"):
								#Setting partition style to either MBR or GPT
								if int(partStyle) == 0:
									partStyle = "MBR"
								elif int(partStyle) == 1:
									partStyle = "GPT"
								else:
									partStyle = ""
							
								#Matching this event info with Registry info for this device
								matcheddev = matchEventDevice(devices, SYSTEM, khycurrentcontrolset, parent, sn, registryId,
									sharedAltSerials or (), sharedAltSerials is not None)
								for d in devices:
									if d is matcheddev:
										#Adding info to device record - if not already present
										exists=False
										isoETime = convertTimestamp(eTime)
										rememberEventRegistryId(d, registryId, isoETime)
																	
										#Checking for other info gaps from the Registry
										if str(d.name) == "None" or str(d.name) == "":
											d.name = make + " " + model
									
										if connect:
											for c in sorted(d.getConnections(), key=lambda c: abs(datetimeDiff(c.time, isoETime))):
												#Checking if event within 3 secs has already been found & recorded
												if (timesInRange(isoETime, c.time, 3)) and "connect" in c.connectionType.lower() and "disconnect" not in c.connectionType.lower():
													exists=True
													if c.volumeSerial == "":
														c.volumeSerial = vsn
													if len(volguid) == 36:
														if c.volumeGUID == "":
															c.volumeGUID = volguid + " (VBR)"
														else:
															c.volumeGUID += " | " + volguid + " (VBR)"
													if c.filesystem == "":
														c.filesystem = vfs
													if c.formatMethod == "":
														c.formatMethod = vfm
													if c.partStyle == "":
														c.partStyle = partStyle
													break
											#Adding new connection info
											if not exists:
												dc = DeviceConnection()
												dc.time = isoETime
												dc.connectionType = "Connect"
												dc.volumeSerial = vsn
												if len(volguid) == 36:
													dc.volumeGUID = volguid + " (VBR)"
												dc.filesystem = vfs
												dc.formatMethod = vfm
												dc.partStyle = partStyle
												d.addConnection(dc)
										if disconnect:
											for c in sorted(d.getConnections(), key=lambda c: abs(datetimeDiff(c.time, isoETime))):
												#Checking if event within 3 secs has already been found & recorded
												if (timesInRange(isoETime, c.time, 3)) and "Disconnect" in c.connectionType:
													exists=True
													if c.ejected == "":
														c.ejected = safeEject
													break
											if not exists:
												dc = DeviceConnection()
												dc.time = isoETime
												dc.connectionType = "Disconnect"
												dc.ejected = safeEject
												d.addConnection(dc)
										
										# Adding extra s/n if the two don't match (and if not already noted)
										# Preserve the event log's alternate serial, when present.
										if sn.strip() and sn.strip().casefold() != d.iSerialNumber.casefold() and sn.strip() not in d.altSerials:
											d.addAltSerial(sn.strip())
			else:
				print(f"File not found: {partDiagEvtx} - parsing skipped")
			
		except Exception as e:
			if not optional:
				raise
			print(f"Error processing {partDiagEvtx}: {e}")

		#StorSvc events enrich existing connections only; do not create connection timestamps
		try:
			if os.path.exists(storsvcEvtx):
				print("Opening: ", storsvcEvtx)
				with evtx.Evtx(storsvcEvtx) as storevtxlog:
					for evtxrecord in storevtxlog.records():
						#print(evtxrecord.xml())
						root = minidom.parseString(evtxrecord.xml())
						eId=""
						eTime=""
						parent=""
						parent_sn=""
						sn=""
						registryId=""
						make=""
						model=""
						fs=""
						partStyle=""
						volCount=""
						devSize=""

						#Getting Event ID & time	
						sysinfo = root.getElementsByTagName('System')[0]
						eId = sysinfo.getElementsByTagName('EventID')[0].firstChild.nodeValue
					
						if eId == storsvcEvtId:
							eTime = sysinfo.getElementsByTagName('TimeCreated')[0].attributes['SystemTime'].value
						
							elements = root.getElementsByTagName('Data')
							for element in elements:
								if element.attributes['Name'].value == "ParentId":
									try:
										parent = element.firstChild.nodeValue
										#get Serial number in ParentId - everything after last '\'
										parent_sn = stripUaspMarker(element.firstChild.nodeValue[element.firstChild.nodeValue.rindex('\\')+1:])
									except:
										pass
								if element.attributes['Name'].value == "RegistryId":
									try:
										registryId = element.firstChild.nodeValue
									except:
										pass
								if element.attributes['Name'].value == "SerialNumber":
									try:
										sn = stripUaspMarker(element.firstChild.nodeValue)
									except:
										pass
								if element.attributes['Name'].value == "VendorId":
									try:
										make = element.firstChild.nodeValue
									except:
										pass
								if element.attributes['Name'].value == "ProductId":
									try:
										model = element.firstChild.nodeValue
									except:
										pass
								if element.attributes['Name'].value == "FileSystem":
									try:
										fs = element.firstChild.nodeValue
									except:
										pass
								if element.attributes['Name'].value == "PartitionStyle":
									try:
										partStyle = element.firstChild.nodeValue
									except:
										pass
								if element.attributes['Name'].value == "VolumeCount":
									try:
										volCount = element.firstChild.nodeValue
									except:
										pass
								if element.attributes['Name'].value == "Size":
									try:
										devSize = element.firstChild.nodeValue
									except:
										pass
							if parent.startswith("USB\\"):
								#Setting partition style to either MBR or GPT, if filesystem field is not blank
								if int(partStyle) == 0:
									partStyle = "MBR"
								elif int(partStyle) == 1:
									partStyle = "GPT"
								else:
									partStyle = ""
							
								#UINT64_MAX is an unavailable size, not a disk capacity.
								if devSize == str(2**64-1):
									devSize = ""
								if not partStyle and not devSize:
									continue
								#Matching this event info with other connection info for this device
								matcheddev = matchEventDevice(devices, SYSTEM, khycurrentcontrolset, parent, sn, registryId,
									sharedAltSerials or (), sharedAltSerials is not None)
								for d in devices:
									if d is matcheddev:
										#Adding info to device record - if not already present
										isoETime = convertTimestamp(eTime)
										rememberEventRegistryId(d, registryId, isoETime)
									
										for c in sorted(d.getConnections(), key=lambda c: abs(datetimeDiff(c.time, isoETime))):
											#Checking if event within 3 secs has already been found & recorded							
											if timesInRange(isoETime, c.time, 3) and "connect" in c.connectionType.lower() and "disconnect" not in c.connectionType.lower():
												if str(d.name) == "None" or str(d.name) == "":
													d.name = make+" "+model
												#Checking if some fields are empty & can be populated
												if c.filesystem == "":
													c.filesystem = fs
												if c.partStyle == "":
													c.partStyle = partStyle
												if c.volumeCount == "":
													c.volumeCount = volCount
												if c.deviceSize == "":
													c.deviceSize = devSize
												if c.connectionType == "":
													c.connectionType = "Connect"
									
										#Checking for other info gaps from the Registry
										if d.name == "":
											d.name = make + " " + model
			else:
				print(f"File not found: {storsvcEvtx} - parsing skipped")

		except Exception as e:
			if not optional:
				raise
			print(f"Error processing {storsvcEvtx}: {e}")

		#Storport events only recorded for UASP devices (and NMVe), not USBSTOR
		try:
			if os.path.exists(storportEvtx):
				print("Opening: ", storportEvtx)
				with evtx.Evtx(storportEvtx) as storptevtxlog:
					for evtxrecord in storptevtxlog.records():
						root = minidom.parseString(evtxrecord.xml())
						eId=""
						eTime=""
						parent=""
						sn=""
						registryId=""
						devtype=""
						boot=""
						readbytes=""
						writebytes=""
						adaptersn=""
						exists=False

						#Getting Event ID & time	
						sysinfo = root.getElementsByTagName('System')[0]
						eId = sysinfo.getElementsByTagName('EventID')[0].firstChild.nodeValue
					
						if eId == storportEvtId:
							eTime = sysinfo.getElementsByTagName('TimeCreated')[0].attributes['SystemTime'].value
						
							elements = root.getElementsByTagName('Data')
							for element in elements:
								if element.attributes['Name'].value == "MiniportName":
									try:
										devtype = element.firstChild.nodeValue
									except:
										pass
								if element.attributes['Name'].value == "RegistryId":
									try:
										registryId = element.firstChild.nodeValue
									except:
										pass
								if element.attributes['Name'].value == "SerialNumber":
									try:
										sn = stripUaspMarker(element.firstChild.nodeValue)
									except:
										pass
								if element.attributes['Name'].value == "BootDevice":
									try:
										boot = element.firstChild.nodeValue
									except:
										pass
								if element.attributes['Name'].value == "AdapterSerialNumber":
									try:
										adaptersn = element.firstChild.nodeValue
									except:
										pass
								if element.attributes['Name'].value == "TotalReadBytes":
									try:
										readbytes = element.firstChild.nodeValue
									except:
										pass
								if element.attributes['Name'].value == "TotalWriteBytes":
									try:
										writebytes = element.firstChild.nodeValue
									except:
										pass
								
							# Match telemetry to ONE observed session. SystemUptime_s is not connection duration.
							if devtype == "UASPStor":
								d = matchEventDevice(devices, SYSTEM, khycurrentcontrolset, "", sn, registryId,
									sharedAltSerials or (), sharedAltSerials is not None)
								if d is not None:
									isoETime = convertTimestamp(eTime)
									rememberEventRegistryId(d, registryId, isoETime)
									c = closestEvent(d, isoETime, disconnect=True)
									if c is None:
										c = connectionAt(d, isoETime)
									if c is not None:
										if c.adapterSerial == "":
											c.adapterSerial = adaptersn
										if c.readBytes == "":
											c.readBytes = readbytes
										if c.writeBytes == "":
											c.writeBytes = writebytes
										if c.bootDevice == "":
											c.bootDevice = boot
			else:
				print(f"File not found: {storportEvtx} - parsing skipped")

		except Exception as e:
			if not optional:
				raise
			print(f"Error processing {storportEvtx}: {e}")

	# Iterating over SOFTWARE\\Microsoft\\Windows Search\\VolumeInfoCache
	if swflag:
		vickhypath = "SOFTWARE\\Microsoft\\Windows Search\\VolumeInfoCache"
		try:
			swdkhy = SOFTWARE.get_key(vickhypath)
			for kvickey in swdkhy.iter_subkeys():
				kdletter = kvickey.name + '\\'
				kvname = kvickey.get_value('VolumeLabel')
				kvname = str(kvname) if kvname not in (None, 0, "") else ""
				if kdletter == "C:\\":
					continue
				klwtime = convertWin64time(kvickey.header.last_modified)

				# A blank label alone cannot uniquely identify an unlabelled volume.
				matches = [kdv for kdv in devices if
					(kvname and kdv.volumeName and kdv.volumeName.casefold() == kvname.casefold()) or
					(not kvname and kdv.lastDriveLetter and kdv.lastDriveLetter.casefold() == kdletter.casefold())]
				if len(matches) != 1:
					continue
				kdv = matches[0]
				con = closestEvent(kdv, klwtime)
				if con is None or con is not lastRegistryConnection(kdv):
					continue
				if kdv.lastDriveLetter == "":
					kdv.setLastDriveLetter(kdletter)
				if kdv.volumeName == "":
					kdv.setVolumeName(kvname)

		except RegistryKeyNotFoundException:
			print(f"Key not found: {vickhypath} - parsing skipped")
			

# Match devices across the two installation snapshots using the full serial and compatible identity.
def sameInstallationDevice(a, b):
	if not a.iSerialNumber or a.iSerialNumber.casefold() != b.iSerialNumber.casefold():
		return False
	# Do not collapse devices with reused serials and incompatible model identities.
	an = str(a.name or "").strip().casefold()
	bn = str(b.name or "").strip().casefold()
	if an and bn and an != bn:
		return bool((a.containerID and b.containerID and a.containerID.casefold() == b.containerID.casefold()) or
			(a.parentPath and b.parentPath and a.parentPath.casefold() == b.parentPath.casefold()))
	# Location-derived serials are not globally unique; require the full registry instance.
	if "&" in a.iSerialNumber:
		if a.containerID and b.containerID and a.containerID.casefold() != b.containerID.casefold():
			return False
		return bool(a.registryInstance and b.registryInstance and
			a.registryInstance.casefold() == b.registryInstance.casefold())
	return True

# Allow an event log to identify a device known only from the other installation.
# Do not borrow timestamps, volume labels, drive letters or other temporal metadata.
def borrowInstallationDevices(devices, otherDevices):
	borrowed = []
	for other in otherDevices:
		if any(sameInstallationDevice(d, other) for d in devices):
			continue
		d = ExternalDevice()
		for field in ("name", "iSerialNumber", "registryInstance", "containerID", "parentPath"):
			setattr(d, field, getattr(other, field))
		devices.append(d)
		borrowed.append(d)
	return borrowed

# Merge overlapping observations with current data taking precedence. Windows.old can only fill missing values or add older, non-duplicate observations.
def mergeInstallationConnections(device, archived):
	currentEvents = list(device.getConnections())
	allEvents = currentEvents + archived.getConnections()
	# A known current Registry last arrival/removal is authoritative. Existing later
	# current event-log observations are also protected; a missing removal can still be filled.
	limits = {}
	for disconnect, stamp in ((False, device.lastConnected), (True, device.lastRemoved)):
		if stamp:
			stamps = [stamp] + [c.time for c in currentEvents if ("disconnect" in c.connectionType.lower()) == disconnect]
			limits[disconnect] = max(datetime.fromisoformat(t) for t in stamps)
	for oldcon in archived.getConnections():
		disconnect = "disconnect" in oldcon.connectionType.lower()
		matches = []
		for con in currentEvents:
			if ("disconnect" in con.connectionType.lower()) != disconnect:
				continue
			if not timesInRange(con.time, oldcon.time, 3):
				continue
			a, b = sorted((datetime.fromisoformat(con.time), datetime.fromisoformat(oldcon.time)))
			if any(a < datetime.fromisoformat(other.time) < b and
				("disconnect" in other.connectionType.lower()) != disconnect for other in allEvents if other.time):
				continue
			matches.append(con)
		if not matches:
			if disconnect in limits and datetime.fromisoformat(oldcon.time) > limits[disconnect]:
				continue
			device.addConnection(oldcon)
			continue
		con = min(matches, key=lambda c: abs(datetimeDiff(c.time, oldcon.time)))
		# A conflicting archived serial at an overlapping timestamp must not
		# overwrite the current record or create a second connection.
		if con.volumeSerial and oldcon.volumeSerial and con.volumeSerial.casefold() != oldcon.volumeSerial.casefold():
			continue
		for field, value in vars(oldcon).items():
			if field not in ("time", "connectionType", "connectDuration", "archiveFields", "notes", "bitLockerProtectors") and getattr(con, field) == "" and value != "":
				setattr(con, field, value)
				if field in ("volumeSerial", "volumeLabel", "driveLetter"):
					con.archiveFields.add(field)

# Re-label the registry-derived first/last events after combining the snapshots.
def relabelInstallationConnections(d):
	for con in d.getConnections():
		con.connectionType = "Disconnect" if "disconnect" in con.connectionType.lower() else "Connect"
	first = closestEvent(d, d.firstConnected) if d.firstConnected else None
	last = closestEvent(d, d.lastConnected) if d.lastConnected else None
	removed = closestEvent(d, d.lastRemoved, disconnect=True) if d.lastRemoved else None
	if first is not None:
		first.connectionType = "First and Last Connect" if first is last else "First Connect"
	if last is not None and last is not first:
		last.connectionType = "Last Connect"
	if removed is not None:
		removed.connectionType = "Last Disconnect"

# Keep current last connect/removal; add any earlier data and gaps in the current Registry without carrying an old volume label into a newer session
def mergeInstallationDevice(d, archived):
	currentLast = d.lastConnected
	archivedLast = archived.lastConnected
	sameLast = bool(currentLast and archivedLast and timesInRange(currentLast, archivedLast, 3))
	if sameLast:
		a, b = sorted((datetime.fromisoformat(currentLast), datetime.fromisoformat(archivedLast)))
		sameLast = not any(a < datetime.fromisoformat(c.time) < b and "disconnect" in c.connectionType.lower()
			for c in d.getConnections() + archived.getConnections() if c.time)
	if sameLast or (archivedLast and not currentLast):
		for field in ("lastDriveLetter", "volumeName"):
			if not getattr(d, field) and getattr(archived, field):
				setattr(d, field, getattr(archived, field))
				d.archiveRegistryFields.add(field)
	# Merge timestamps before updating
	mergeInstallationConnections(d, archived)
	values = [v for v in (d.firstConnected, archived.firstConnected) if v]
	if values:
		d.firstConnected = min(values, key=datetime.fromisoformat)
	for field in ("lastConnected", "lastRemoved"):
		if not getattr(d, field):
			setattr(d, field, getattr(archived, field))
	# Older installations only fill an otherwise missing output RegistryId.
	if not d.getOutputDiskId():
		d.eventRegistryId = archived.getOutputDiskId().split(" | ")[0]
	for field in ("name", "diskId", "registryInstance", "containerID", "parentPath"):
		if not getattr(d, field):
			setattr(d, field, getattr(archived, field))
	for account in archived.userAccounts:
		if account not in d.userAccounts:
			d.addUser(account)
	for serial in archived.altSerials:
		if serial and serial.casefold() != d.iSerialNumber.casefold() and not any(serial.casefold() == a.casefold() for a in d.altSerials):
			d.addAltSerial(serial)
	relabelInstallationConnections(d)

# Mark metadata from the lower-priority archived installation.
def markArchivedDevices(devices):
	for d in devices:
		for field in ("lastDriveLetter", "volumeName"):
			if getattr(d, field):
				d.archiveRegistryFields.add(field)
		for con in d.getConnections():
			for field in ("volumeSerial", "volumeLabel", "driveLetter"):
				if getattr(con, field):
					con.archiveFields.add(field)

def mergeInstallations(devices, archivedDevices):
	currentDevices = list(devices)
	for archived in archivedDevices:
		matches = [d for d in currentDevices if sameInstallationDevice(d, archived)]
		if len(matches) == 1 and sum(sameInstallationDevice(matches[0], other) for other in archivedDevices) == 1:
			mergeInstallationDevice(matches[0], archived)
		else:
			# Archived-only devices are included without altering their original records.
			devices.append(archived)
	return devices

# Fill an empty LNK-derived field; only current evidence may supersede an archived value.
def setLnkField(con, field, value, archived):
	if value and (not getattr(con, field) or (not archived and field in con.archiveFields)):
		setattr(con, field, value)
		if archived:
			con.archiveFields.add(field)
		else:
			con.archiveFields.discard(field)

# Only these BitLocker status events populate Notes. 775 and 796 remain metadata sources.
BITLOCKER_NOTES = {
	"768": "BitLocker enabled",
	"773": "BitLocker suspended",
	"774": "BitLocker resumed",
	"778": "BitLocker disabled",
}

# The VBR may contain a fixed BitLocker format GUID, rather than a volume identifier.
# Neither those signatures nor the all-zero GUID can identify a particular USB volume.
BITLOCKER_NON_VOLUME_GUIDS = {
	"00000000-0000-0000-0000-000000000000",
	"4967d63b-2e29-4ad8-8399-f6a339e3d001",
	"92a84d3b-dd80-4d9e-ba83-78b79c28e66c",
}
GUID_PATTERN = re.compile(r"(?<![0-9a-f])[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(?![0-9a-f])", re.I)

def bitLockerGuid(value):
	match = GUID_PATTERN.search(value or "")
	if match:
		guid = match.group().lower()
		if guid not in BITLOCKER_NON_VOLUME_GUIDS:
			return guid
	return ""

def bitLockerConnectionGuids(con):
	vbr, win = set(), set()
	for value in con.volumeGUID.split(" | "):
		guid = bitLockerGuid(value)
		if guid and value.endswith(" (VBR)"):
			vbr.add(guid)
		elif guid and value.endswith(" (Win)"):
			win.add(guid)
	return vbr, win

def bitLockerEvent(xml):
	root = minidom.parseString(xml)
	sysinfo = root.getElementsByTagName("System")[0]
	if sysinfo.getElementsByTagName("Provider")[0].getAttribute("Name") != "Microsoft-Windows-BitLocker-API":
		return None
	eid = sysinfo.getElementsByTagName("EventID")[0].firstChild.nodeValue
	if eid not in BITLOCKER_NOTES and eid not in ("775", "796"):
		return None
	timestamp = sysinfo.getElementsByTagName("TimeCreated")[0].getAttribute("SystemTime")
	# EVTX timestamps may contain T, Z and seven fractional-second digits.
	timestamp = re.sub(r"\.(\d+)", lambda match: "." + (match.group(1) + "000000")[:6], timestamp)
	eventtime = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
	if eventtime.tzinfo is None:
		eventtime = eventtime.replace(tzinfo=timezone.utc)
	data = {element.getAttribute("Name"): "".join(child.nodeValue for child in element.childNodes
		if child.nodeType in (child.TEXT_NODE, child.CDATA_SECTION_NODE)).strip()
		for element in root.getElementsByTagName("Data")}
	# Event 768 records the security context of the encryption-start event.
	if eid == "768":
		security = sysinfo.getElementsByTagName("Security")
		userSid = security[0].getAttribute("UserID").strip() if security else ""
		data["_UserSID"] = userSid if re.fullmatch(r"S-\d+(?:-\d+)+", userSid, re.I) else ""
	return eventtime.astimezone(timezone.utc).isoformat(), eid, data

def bitLockerVolumeLabel(data):
	# VolumeName is often a device path / volume GUID, not a filesystem label.
	label = data.get("VolumeLabel", "").strip()
	if label:
		return label
	name = data.get("VolumeName", "").strip()
	if not name or GUID_PATTERN.search(name) or any(c in name for c in "\\/:"):
		return ""
	return name

def bitLockerDriveLetter(data):
	for name in ("VolumeMountPoint", "VolumeName"):
		match = re.fullmatch(r"([A-Za-z]):[\\/]?", data.get(name, "").strip())
		if match:
			return match.group(1).upper() + ":\\"
	return ""

# Match BitLocker events to existing sessions only. No matching by timestamp or drive letter alone.
# Direct GUID matches can establish a second event GUID alias for the same session.
def matchBitLockerEvents(devices, events, archived=False):
	events = sorted(events, key=lambda event: datetime.fromisoformat(event[0]))
	aliases = {}
	def candidates(timestamp, data, useAliases):
		ident = bitLockerGuid(data.get("IdentificationGUID", ""))
		volume = bitLockerGuid(data.get("VolumeName", ""))
		matches = []
		ambiguous = False
		for d in devices:
			con = lnkConnectionAt(d, timestamp)
			candidate = con if con is not None else connectionAt(d, timestamp)
			if candidate is None:
				continue
			vbr, win = bitLockerConnectionGuids(candidate)
			# Only compare the Windows volume GUID with VolumeName; IdentificationGUID
			# and the VBR GUID may represent different identifiers.
			knownIdent, knownVolume = aliases.get(candidate, (set(), set())) if useAliases else (set(), set())
			if volume and win and volume not in win and volume not in vbr:
				continue
			if not ((ident and (ident in vbr or ident in knownIdent)) or
					(volume and (volume in vbr or volume in win or volume in knownVolume))):
				continue
			if con is None:
				ambiguous = True
			else:
				matches.append(con)
		return matches[0] if len(matches) == 1 and not ambiguous else None

	# Learn aliases only from a unique, direct GUID match within a valid session.
	for timestamp, eid, data in events:
		con = candidates(timestamp, data, False)
		if con is None:
			continue
		ident, volume = aliases.setdefault(con, (set(), set()))
		ig = bitLockerGuid(data.get("IdentificationGUID", ""))
		vg = bitLockerGuid(data.get("VolumeName", ""))
		if ig:
			ident.add(ig)
		if vg:
			volume.add(vg)

	for timestamp, eid, data in events:
		con = candidates(timestamp, data, True)
		if con is None:
			continue
		# Preserve already established metadata. Current sources precede Windows.old.
		setLnkField(con, "driveLetter", bitLockerDriveLetter(data), archived)
		setLnkField(con, "volumeLabel", bitLockerVolumeLabel(data), archived)
		ident = bitLockerGuid(data.get("IdentificationGUID", ""))
		volume = bitLockerGuid(data.get("VolumeName", ""))
		# Only numerical recovery-password protectors have the recovery Key ID we want.
		protectorType = data.get("ProtectorType", "").strip()
		try:
			protectorType = int(protectorType, 16 if protectorType.lower().startswith("0x") else 10)
		except ValueError:
			protectorType = 0
		protector = bitLockerGuid(data.get("ProtectorGUID", "")) if protectorType == 3 else ""
		if eid == "775" and protector:
			record = (timestamp, ident, volume, protector)
			if record not in con.bitLockerProtectors:
				con.bitLockerProtectors.append(record)
		note = BITLOCKER_NOTES.get(eid)
		if note:
			record = (timestamp, note, ident, volume, protector, data.get("_UserSID", "") if eid == "768" else "")
			if record not in con.notes:
				con.notes.append(record)

def parseBitLockerLogs(kmtvol, devices, archived=False):
	if not kmtvol:
		return
	bitlockerEvtx = kmtvol + "Windows/System32/winevt/Logs/Microsoft-Windows-BitLocker%4BitLocker Management.evtx"
	if not os.path.isfile(bitlockerEvtx):
		return
	events = []
	print("Opening: ", bitlockerEvtx)
	try:
		with evtx.Evtx(bitlockerEvtx) as evtxlog:
			for record in evtxlog.records():
				try:
					event = bitLockerEvent(record.xml())
				except Exception as e:
					print(f"Error processing {bitlockerEvtx}: {e}")
					continue
				if event is not None:
					events.append(event)
	except Exception as e:
		print(f"Error processing {bitlockerEvtx}: {e}")
	# Process records already extracted even if the log is incomplete.
	matchBitLockerEvents(devices, events, archived)

def parseLnkFiles(devices, userfolders, archived=False):
	#Parsing LNK files to get other drive letters, volume names and VSNs
	for usrdir in userfolders:
		currusrlnkhydir = usrdir+"/AppData/Roaming/Microsoft/Windows/Recent/"
		if os.path.isdir(currusrlnkhydir) and len(currusrlnkhydir) != 0:
			try:
				lnkfiles = os.listdir(currusrlnkhydir)
			except OSError as e:
				if not archived:
					raise
				print(f"Error processing {currusrlnkhydir}: {e}")
				continue
			for f in lnkfiles:
				if f.lower().endswith(".lnk"):
					fpath=currusrlnkhydir+f
					
					try:
						try:
							result = subprocess.run(
								['lnkparse', '-j', fpath],
								capture_output=True,
								text=True,
								check=False,
							)
							data = result.stdout
						except FileNotFoundError:
							data = ""
						
						if "DRIVE_REMOVABLE" in data or "DRIVE_FIXED" in data:
							fmtime = datetime.fromtimestamp(os.path.getmtime(fpath), timezone.utc).isoformat()

							lnkdata = json.loads(data)
							linkinfo = lnkdata.get("link_info", {})
							volinfo = linkinfo.get("location_info", {})

							serial = volinfo.get("drive_serial_number")
							lsn = f"{int(serial, 16) if isinstance(serial, str) else int(serial):08x}" if serial not in (None, "") else ""

							vlbl = (
								volinfo.get("volume_label_unicode")
								or volinfo.get("volume_label")
								or ""
							)

							lpath = (
								linkinfo.get("local_base_path_unicode")
								or linkinfo.get("local_base_path")
								or ""
							)

							ldl = lpath[0] if len(lpath) > 1 and lpath[1] == ":" else ""
							
							# Find a known VSN, or fall back to a unique matching volume name.
							if not lsn:
								continue
							knowndevs = [d for d in devices if any(
								lnkSerialMatches(c, lsn) for c in d.getConnections())]
							# Fixed disks may be USB SSDs, but also internal disks.
							# Only use fixed-drive LNKs if the VSN already identifies a USB device.
							if volinfo.get("drive_type") == "DRIVE_FIXED" and not knowndevs:
								continue
							matches = {}
							ambiguous = False
							for d in devices:
								con = lnkConnectionAt(d, fmtime)
								# An earlier connection without a recorded disconnect must not receive LNK data, or ignore if it would otherwise make the match ambiguous.
								candidate = con if con is not None else connectionAt(d, fmtime)
								if candidate is None:
									continue
								if knowndevs:
									if d not in knowndevs:
										continue
									if candidate.volumeSerial and not lnkSerialMatches(candidate, lsn) and (archived or "volumeSerial" not in candidate.archiveFields):
										continue
								else:
									volname = candidate.volumeLabel
									if not (vlbl and volname and volname.strip().casefold() == vlbl.strip().casefold()):
										continue
								if con is None:
									ambiguous = True
								else:
									matches[d] = con

							# Do not assign to multiple possible devices, or overwrite a VSN.
							if len(matches) == 1 and not ambiguous:
								matcheddev, matchedcon = list(matches.items())[0]
								if matchedcon.volumeSerial and lnkSerialMatches(matchedcon, lsn):
									# Keep the full NTFS serial when the LNK confirms its low 32 bits.
									if not archived:
										matchedcon.archiveFields.discard("volumeSerial")
								elif not matchedcon.volumeSerial or (not archived and "volumeSerial" in matchedcon.archiveFields):
									setLnkField(matchedcon, "volumeSerial", lsn, archived)
								else:
									continue
								if ldl:
									setLnkField(matchedcon, "driveLetter", ldl+":\\", archived)
								if vlbl:
									setLnkField(matchedcon, "volumeLabel", vlbl, archived)

					except Exception as e:
						print(f"ERROR processing {fpath}: {e.__class__.__name__}: {e}")
		else:
			if ("Users/All Users/" not in currusrlnkhydir) and ("Users/Default/" not in currusrlnkhydir) and ("Users/Public/" not in currusrlnkhydir):
				print(f"User Recent folder not found or empty at: {currusrlnkhydir} - parsing skipped")
		

# Remove conflicting data when a current LNK established a different value on the last connection. LNK values remain confined to their connection records.
def clearConflictingArchivedRegistry(devices):
	for d in devices:
		lastcon = lastRegistryConnection(d)
		if lastcon is None:
			continue
		for field, confield in (("lastDriveLetter", "driveLetter"), ("volumeName", "volumeLabel")):
			oldval = getattr(d, field)
			newval = getattr(lastcon, confield)
			if field not in d.archiveRegistryFields or not oldval or not newval or confield in lastcon.archiveFields:
				continue
			if oldval.casefold() == newval.casefold():
				continue
			setattr(d, field, "")
			d.archiveRegistryFields.discard(field)
			for con in d.getConnections():
				if con.connectionType == "Last Disconnect" and confield in con.archiveFields:
					setattr(con, confield, "")
					con.archiveFields.discard(confield)

### ---MAIN function--- ###
if __name__ == "__main__":
	printHeader()

	# Check & parse passed-in arguments
	nextarg=""
	sysHive=""
	swHive=""
	userHives=[]
	userfolders=[]
	oldUserfolders=[]
	kmtvol=""
	ntuflag=False
	swflag=False
	csvout=False
	kvout=True
	outcsvdir=""
	
	for karg in sys.argv:
		if nextarg == 'system':
			sysHive=karg
			nextarg=""
		if nextarg == 'software':
			swHive=karg
			nextarg=""
		if nextarg == 'ntuser':
			userHives.append(karg)
			nextarg=""
		if nextarg == 'output':
			if karg == "csv":
				csvout=True
				kvout=False
		if nextarg == 'volume':
			kmtvol=karg
			nextarg=""
		if nextarg == 'outputdir':
			outcsvdir=karg
			nextarg=""
		if karg == "-h":
			printHelp()
			sys.exit()
		if karg == "-s":
			nextarg='system'
		if karg == "-w":
			nextarg='software'
		if karg == "-u":
			nextarg='ntuser'
		if karg == "-o":
			nextarg='output'
		if karg == "-v":
			nextarg='volume'
		if karg == "-d":
			nextarg='outputdir'
			
	#Output files if CSV option is selected - outputs to two files: usb-info & timeline
	if outcsvdir != "":
		csvoutfile = outcsvdir+"/usb-info.csv"
		timelinefile = outcsvdir+"/usb-timeline.csv"
	else:
		csvoutfile = "usb-info.csv"
		timelinefile = "usb-timeline.csv"

	#if volume option is provided, find Registry hives
	if kmtvol:
		if not kmtvol.endswith("/"):
			kmtvol = kmtvol + "/"

		#Checking if volume is full mounted image or a KAPE triage image & getting drive letter it's mounted as...
		dl=""
		try:
			items = "\n".join(os.listdir(kmtvol))
		except FileNotFoundError:
			items = ""
		for i in items.split('\n'):
			if len(i) == 1:
				dl=i
		if dl!="" and (os.path.isdir(kmtvol+dl+"/Windows") or os.path.isdir(kmtvol+dl+"/Windows.old")):
			kmtvol+=dl+"/"	
		# Locate the current installation and, when present, the previous installation.
		sysHive, swHive, userHives, userfolders = findInstallationHives(kmtvol)

	oldvol = kmtvol+"Windows.old/" if kmtvol and os.path.isdir(kmtvol+"Windows.old") else ""
	try:
		devices, SYSTEM, SOFTWARE, khycurrentcontrolset = readInstallationRegistry(sysHive, swHive, userHives, bool(oldvol))
	except Exception as e:
		if not oldvol:
			raise
		print(f"Error processing {kmtvol} Registry hives: {e}")
		devices, SYSTEM, SOFTWARE, khycurrentcontrolset = [], None, None, ""
	if oldvol:
		oldSysHive, oldSwHive, oldUserHives, oldUserfolders = findInstallationHives(oldvol, archived=True)
		try:
			oldDevices, oldSYSTEM, oldSOFTWARE, oldControlSet = readInstallationRegistry(oldSysHive, oldSwHive, oldUserHives, True)
		except Exception as e:
			print(f"Error processing {oldvol} Registry hives: {e}")
			oldDevices, oldSYSTEM, oldSOFTWARE, oldControlSet = [], None, None, ""
		if SYSTEM is None and oldSYSTEM is None:
			print("SYSTEM Hive '"+sysHive+"' does not exist")
			print()
			printHelp()
			sys.exit()

		# Match logs to devices from their own Registry
		currentRegistryDevices = list(devices)
		oldRegistryDevices = list(oldDevices)
		currentBorrowed = borrowInstallationDevices(devices, oldRegistryDevices)
		oldBorrowed = borrowInstallationDevices(oldDevices, currentRegistryDevices)
		# Pre-scan both installations before using a serial alias as identity.
		aliasParents = {}
		currentScanned = scanEventAliases(kmtvol, devices, SYSTEM if SYSTEM is not None else oldSYSTEM,
			khycurrentcontrolset if SYSTEM is not None else oldControlSet, aliasParents)
		oldScanned = scanEventAliases(oldvol, oldDevices, oldSYSTEM if oldSYSTEM is not None else SYSTEM,
			oldControlSet if oldSYSTEM is not None else khycurrentcontrolset, aliasParents)
		sharedAltSerials = {serial for serial, parents in aliasParents.items() if len(parents) > 1} if currentScanned and oldScanned else None
		parseInstallationLogs(kmtvol, devices, SYSTEM if SYSTEM is not None else oldSYSTEM,
			SOFTWARE, khycurrentcontrolset if SYSTEM is not None else oldControlSet, optional=True, sharedAltSerials=sharedAltSerials)
		parseInstallationLogs(oldvol, oldDevices, oldSYSTEM if oldSYSTEM is not None else SYSTEM,
			oldSOFTWARE, oldControlSet if oldSYSTEM is not None else khycurrentcontrolset, optional=True, sharedAltSerials=sharedAltSerials)
		# Drop borrowed identities that did not have any matching observations in that installation.
		devices = [d for d in devices if d not in currentBorrowed or d.getConnections()]
		oldDevices = [d for d in oldDevices if d not in oldBorrowed or d.getConnections()]
		markArchivedDevices(oldDevices)
		devices = mergeInstallations(devices, oldDevices)
	else:
		aliasParents = {}
		scanned = scanEventAliases(kmtvol, devices, SYSTEM, khycurrentcontrolset, aliasParents)
		sharedAltSerials = {serial for serial, parents in aliasParents.items() if len(parents) > 1} if scanned else None
		parseInstallationLogs(kmtvol, devices, SYSTEM, SOFTWARE, khycurrentcontrolset, sharedAltSerials=sharedAltSerials)

	# WPD, MountedDevices and VolumeInfoCache describe the last known volume.
	# Restrict the registry drive letter and label to the last connection and its recorded last disconnect.
	for d in devices:
		lastcon = lastRegistryConnection(d)
		if lastcon is None:
			continue
		if lastcon.driveLetter == "":
			lastcon.driveLetter = d.lastDriveLetter
			if "lastDriveLetter" in d.archiveRegistryFields:
				lastcon.archiveFields.add("driveLetter")
		if lastcon.volumeLabel == "":
			lastcon.volumeLabel = d.volumeName
			if "volumeName" in d.archiveRegistryFields:
				lastcon.archiveFields.add("volumeLabel")
		for con in d.getConnections():
			if datetimeDiff(lastcon.time, con.time) <= 0:
				continue
			if "disconnect" in con.connectionType.lower():
				if con.connectionType == "Last Disconnect":
					if con.driveLetter == "":
						con.driveLetter = d.lastDriveLetter
						if "lastDriveLetter" in d.archiveRegistryFields:
							con.archiveFields.add("driveLetter")
					if con.volumeLabel == "":
						con.volumeLabel = d.volumeName
						if "volumeName" in d.archiveRegistryFields:
							con.archiveFields.add("volumeLabel")
				break

	# Current user LNKs take priority; archived user LNKs fill gaps only.
	parseLnkFiles(devices, userfolders)
	parseBitLockerLogs(kmtvol, devices)
	clearConflictingArchivedRegistry(devices)
	parseLnkFiles(devices, oldUserfolders, archived=True)
	parseBitLockerLogs(oldvol, devices, archived=True)

	# Calculate the observed session interval without treating system uptime as duration.
	for d in devices:
		start = None
		for con in d.getConnections():
			ctype = con.connectionType.lower()
			if "disconnect" in ctype:
				if start is not None:
					seconds = datetimeDiff(start.time, con.time)
					if seconds >= 0:
						con.connectDuration = str(round(seconds, 6))
				start = None
			elif "connect" in ctype:
				start = con

	#Print output in CSV or key-value pair format
	print()
	if csvout:
		outputCSV(devices, csvoutfile)
		outputTimeline(devices, timelinefile)
	if kvout:
		outputKV(devices)
