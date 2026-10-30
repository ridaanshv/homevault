export namespace main {
	
	export class DesktopState {
	    storageDir: string;
	    ownerConfigured: boolean;
	    port: number;
	    allowLan: boolean;
	    discoveredIps: string[];
	    serverStatus: server.Status;
	    configPath: string;
	    backupWarning: string;
	
	    static createFrom(source: any = {}) {
	        return new DesktopState(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.storageDir = source["storageDir"];
	        this.ownerConfigured = source["ownerConfigured"];
	        this.port = source["port"];
	        this.allowLan = source["allowLan"];
	        this.discoveredIps = source["discoveredIps"];
	        this.serverStatus = this.convertValues(source["serverStatus"], server.Status);
	        this.configPath = source["configPath"];
	        this.backupWarning = source["backupWarning"];
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}

}

export namespace server {
	
	export class Status {
	    running: boolean;
	    bindAddress: string;
	    port: number;
	    allowLan: boolean;
	    localUrl: string;
	    lanUrls: string[];
	    storageDir: string;
	    ownerReady: boolean;
	    maxUploadBytes: number;
	
	    static createFrom(source: any = {}) {
	        return new Status(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.running = source["running"];
	        this.bindAddress = source["bindAddress"];
	        this.port = source["port"];
	        this.allowLan = source["allowLan"];
	        this.localUrl = source["localUrl"];
	        this.lanUrls = source["lanUrls"];
	        this.storageDir = source["storageDir"];
	        this.ownerReady = source["ownerReady"];
	        this.maxUploadBytes = source["maxUploadBytes"];
	    }
	}

}

